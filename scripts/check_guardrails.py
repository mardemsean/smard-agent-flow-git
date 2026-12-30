#!/usr/bin/env python3
"""
Deterministic fail-closed pre-commit, pre-push, and CI repository guardrails for SMard-Agent-Flow v0.7.0.

100% self-contained Python 3 stdlib implementation enforcing:
  1. Baseline-locked Atomic Micro-PR ceiling (<= 20 reviewable files, <= 800 changed lines by default, with
     non-reciprocal SHA-256 + Git-mode verified mirror carve-outs and immutable merge-base-pinned bootstrap transition).
  2. Strict .md-only policy (blocks unapproved .txt files, including full-tree audit when `.smard-guardrails.json` changes)
     and working-tree + Git-tree `.gitleaksignore` / `.gitleaks.toml` guard.
  3. Git blob size ceiling (< 45 MB) and symlink-replacement / absolute-target block (`120000` mode).
  4. 100% self-contained worktree rule across Windows, macOS, and Linux personal profile paths (including UTF-16 blobs
     and `-I`/`-L` compiler flags) and external worktree roots (redacting matched personal identifiers in all outputs).
  5. Baseline-unioned protected file deletion, baseline-unioned `upstream_manifest.json` thin-adapter AST checks, and
     unmodified historical row immutability on append-only ledgers, plus `--exact-base` rewind protection.
  6. Thin-adapter AST ceiling (1..180 effective LOC excluding pure single-statement docstrings + mandatory absolute `required_import`).
  7. Merge conflict markers (stateful CommonMark-fence-aware), full-blob NUL-free mandatory text formats, strict RFC-8259
     JSON (no duplicate keys, no NaN/Infinity, no float overflow), TOML parsing, and UTF-8 no-BOM across `.json/.sh/.yaml/.yml/.toml/.py/.md`.
  8. Unsuppressible external `gitleaks` secret scan across both diffs and raw changed blobs (`--config` pinned to built-in
     `useDefault = true`, `--ignore-gitleaks-allow`, empty ignore-dir, `GITLEAKS_CONFIG*` stripped).
"""

from __future__ import annotations

import argparse
import ast
import functools
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_FILE_BYTES = 45 * 1024 * 1024
EMPTY_TREE_OID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_HEX_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_FORBIDDEN_WIN_BATCH_EXTS = {".bat", ".cmd"}

_FOUNDING_MAIN_SHA = "a2f7595ae4e314c27903638939b290a6af8186c8"

# Immutable one-time bootstrap transition pins for legacy PR #9 and founding PR #11 against main a2f7595ae4e314c27903638939b290a6af8186c8.
# Permanently expires automatically the moment main advances past a2f7595ae4e314c27903638939b290a6af8186c8
# (and for the single exact-base founding merge push onto main, expires on the next push once base leaves a2f7595).
_IMMUTABLE_BOOTSTRAP_TRANSITIONS: dict[tuple[str, str], tuple[int, int, str]] = {
    (
        "feat/v0.7.0-idd-deterministic-gates-templates",
        _FOUNDING_MAIN_SHA,
    ): (
        125,
        27500,
        "Pre-existing v0.7.0 PR #9 (+ merged PR #11) remediation slice; expires permanently once main advances past a2f7595",
    ),
    (
        "feat/deterministic-hooks-ci-guardrails",
        "31a6395eb2ea30d3b9e29907a790be7e35270eea",
    ): (
        28,
        11000,
        "Stacked founding deterministic guardrails & dual_reviewer slice PR #11; expires permanently once main advances past a2f7595",
    ),
    (
        "feat/deterministic-hooks-ci-guardrails",
        "4ad82c9bb1352f12bb5aab5345f8192400bc6a38",
    ): (
        28,
        11000,
        "Founding PR #11 incremental dual_reviewer bundling push; expires permanently once main advances past a2f7595",
    ),
    (
        "feat/deterministic-hooks-ci-guardrails",
        _FOUNDING_MAIN_SHA,
    ): (
        125,
        27500,
        "Cumulative stacked founding PR #9 + PR #11 pre-push slice onto main; expires permanently once main advances past a2f7595",
    ),
    (
        "main",
        _FOUNDING_MAIN_SHA,
    ): (
        125,
        27500,
        "Single founding merge push onto main from a2f7595; expires immediately on next push",
    ),
}

# Dynamically constructed patterns so this module never self-matches.
_FORBIDDEN_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Windows user profile path",
        re.compile(r"[A-Za-z]:(?:\\{1,2}|/)" + r"Users(?:\\{1,2}|/)[^/\\\"'<>|:\r\n]+", re.I),
    ),
    (
        "external all-git-worktrees path",
        re.compile(r"[A-Za-z]:(?:\\{1,2}|/)all-git-" + r"worktrees", re.I),
    ),
    (
        "external .codex drive path",
        re.compile(r"[A-Za-z]:(?:\\{1,2}|/)\." + r"codex(?:\\{1,2}|/)", re.I),
    ),
    (
        "external HYPERBRAIN B-drive path",
        re.compile(r"\bB:(?:\\{1,2}|/)[A-Za-z0-9_.-]+", re.I),
    ),
    (
        "macOS personal home directory path",
        re.compile(r"(?:(?<![A-Za-z0-9_./])|(?<=(?<![A-Za-z0-9_./-])-[IL])|(?<=file://))/" + r"Users/[^\s/\\\"'<>|:\r\n]+"),
    ),
    (
        "Linux personal home directory path",
        re.compile(r"(?:(?<![A-Za-z0-9_./])|(?<=(?<![A-Za-z0-9_./-])-[IL])|(?<=file://))/" + r"home/[^\s/\\\"'<>|:\r\n]+"),
    ),
]

_SAFE_BRANCH_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(?:(`{3,})[^`]*$|(~{3,}).*$)")
_UNSAFE_LEDGER_REGEX_RE = re.compile(r"(?:\+|\*|\})\s*(?:\+|\*|\{)|\\[1-9]")
_NO_BOM_EXTS = frozenset(
    {
        ".json",
        ".sh",
        ".yaml",
        ".yml",
        ".toml",
        ".py",
        ".md",
        ".sdd",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".jsx",
        ".tsx",
        ".rs",
        ".go",
        ".css",
        ".html",
    }
)
_SANITIZED_ENV_PREFIXES = ("GIT_CONFIG_", "SSH_ASKPASS")
_SANITIZED_ENV_EXACT = frozenset(
    {"NODE_OPTIONS", "GIT_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_CONFIG", "GIT_EXTERNAL_DIFF"}
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RECEIPT_3A_MODES = frozenset({"local-window", "interactive-terminal"})
_RECEIPT_3A_RE = re.compile(
    r"""(?:ratification_receipt_sha256|"receipt_sha256"|receipt_sha256)\s*[:=]\s*["']?[0-9a-f]{64}["']?""",
    re.IGNORECASE,
)


def _is_safe_branch_token(name: str) -> bool:
    s = name.strip()
    if not s or s.startswith(("-", "/", ".")) or s.endswith(("/", ".", ".lock")) or ".." in s or "//" in s or "@{" in s:
        return False
    return _SAFE_BRANCH_TOKEN_RE.fullmatch(s) is not None


def _is_genuine_binary_blob(raw: bytes | None) -> bool:
    if raw is None or len(raw) == 0:
        return True
    if b"\x00" in raw:
        return True
    try:
        raw.decode("utf-8", errors="strict")
        return False
    except UnicodeDecodeError:
        return True


def _try_decode_utf16_text(raw: bytes) -> str | None:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16", errors="strict")
        except UnicodeDecodeError:
            return None
    if len(raw) >= 4 and len(raw) % 2 == 0 and b"\x00" in raw:
        even_nuls = sum(1 for b in raw[0::2] if b == 0)
        odd_nuls = sum(1 for b in raw[1::2] if b == 0)
        half = len(raw) // 2
        try:
            if odd_nuls >= max(2, (half * 2) // 3) and even_nuls <= odd_nuls // 3:
                return raw.decode("utf-16-le", errors="strict")
            if even_nuls >= max(2, (half * 2) // 3) and odd_nuls <= even_nuls // 3:
                return raw.decode("utf-16-be", errors="strict")
        except UnicodeDecodeError:
            return None
    return None


def _safe_print_line(text: str, stream: Any = None) -> None:
    out_stream = sys.stdout if stream is None else stream
    try:
        out_stream.write(text + "\n")
        out_stream.flush()
    except UnicodeEncodeError:
        buf = getattr(out_stream, "buffer", None)
        if buf is not None:
            buf.write((text + "\n").encode("utf-8", errors="backslashreplace"))
            buf.flush()
        else:
            out_stream.write(text.encode("ascii", errors="backslashreplace").decode("ascii") + "\n")
            out_stream.flush()


def _write_utf8_json_stdout(payload: Any) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n")
        sys.stdout.flush()


_CONFLICT_START_RE = re.compile(r"^<{7}(?: |$)")
_CONFLICT_MID_RE = re.compile(r"^={7}(?: |$)")
_CONFLICT_END_RE = re.compile(r"^>{7}(?: |$)")

_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf",
    ".sqlite", ".sqlite3", ".db", ".whl", ".tgz", ".gz", ".zip", ".7z",
    ".rar", ".xlsx", ".xls", ".parquet", ".pyc", ".pyo", ".exe", ".dll", ".so",
}

_MANDATORY_UTF8_TEXT_EXTS = {
    ".py", ".json", ".toml", ".yaml", ".yml", ".md", ".ps1", ".sh",
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".css",
    ".cmd", ".bat", ".nsi", ".ini", ".cfg", ".xml", ".csv",
}


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    return False


def _is_darwin_system_root_alias(cur: Path) -> bool:
    if sys.platform != "darwin":
        return False
    if cur.parent != Path("/") or cur.name not in {"var", "tmp", "etc"}:
        return False
    try:
        target = os.readlink(cur)
    except OSError:
        return False
    return target in {f"private/{cur.name}", f"/private/{cur.name}"}


def _is_posix_world_writable(path: Path) -> bool:
    if os.name == "nt":
        return False
    try:
        st = os.stat(path)
        return bool(st.st_mode & stat.S_IWOTH)
    except OSError:
        return True


def redact_personal_paths(text: str) -> str:
    out = text
    for _, pat in _FORBIDDEN_PATH_PATTERNS:
        out = pat.sub("<redacted-personal-path>", out)
    return out


def _reject_nonstandard_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {const_str!r} is forbidden")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key {k!r} is forbidden")
        out[k] = v
    return out


def strict_json_loads(raw_text: str) -> Any:
    try:
        obj = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonstandard_json_constant,
        )
        json.dumps(obj, allow_nan=False)
        return obj
    except RecursionError as exc:
        raise ValueError("JSON nesting depth limit exceeded") from exc


def _is_zero_oid(val: str) -> bool:
    s = val.strip()
    return len(s) in {40, 64} and all(ch == "0" for ch in s)


def _is_skill_markdown(rel: str) -> bool:
    return rel == "SKILL.md" or rel.endswith("/SKILL.md")


@functools.lru_cache(maxsize=512)
def _cached_resolve_str(raw: str) -> str:
    if os.name == "nt" and raw.startswith(("\\\\", "//")):
        return os.path.abspath(raw)
    p = Path(raw)
    if os.name == "nt" and p.drive and not os.path.exists(p.drive + "\\"):
        return os.path.abspath(raw)
    try:
        return str(p.resolve(strict=False))
    except OSError:
        return os.path.abspath(raw)


def _fast_resolve(p: Path) -> Path:
    return Path(_cached_resolve_str(str(p)))


def _is_offhost_unc(raw_ptr: str, anchor: Path) -> bool:
    if os.name != "nt":
        return False
    return raw_ptr.startswith(("\\\\", "//")) and not str(anchor).startswith(("\\\\", "//"))


@functools.lru_cache(maxsize=64)
def _discover_checkout_roots_cached(seeds_key: tuple[str, ...]) -> tuple[Path, ...]:
    roots: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path | None) -> None:
        if p is None:
            return
        s = str(p)
        if os.name == "nt" and s.startswith(("\\\\", "//")):
            return
        res = _fast_resolve(p)
        key = str(res).lower() if os.name == "nt" else str(res)
        if key not in seen:
            seen.add(key)
            roots.append(res)

    def _add_linked_worktrees_from_common_dir(common_git_dir: Path) -> None:
        if not _lexists(common_git_dir) or is_reparse_or_symlink(common_git_dir):
            return
        _add(common_git_dir)
        _add(common_git_dir.parent)
        wt_root = common_git_dir / "worktrees"
        if not _lexists(wt_root) or is_reparse_or_symlink(wt_root) or not wt_root.is_dir():
            return
        for wt_entry in sorted(wt_root.iterdir()):
            if is_reparse_or_symlink(wt_entry) or not wt_entry.is_dir():
                continue
            gitdir_file = wt_entry / "gitdir"
            if not _lexists(gitdir_file) or is_reparse_or_symlink(gitdir_file) or not gitdir_file.is_file():
                continue
            raw_gd = gitdir_file.read_text(encoding="utf-8", errors="replace").strip()
            if not raw_gd or _is_offhost_unc(raw_gd, wt_entry):
                continue
            gd_path = Path(raw_gd)
            if not gd_path.is_absolute():
                gd_path = _fast_resolve(wt_entry / gd_path)
            _add(gd_path)
            _add(gd_path.parent)

    for raw_seed in seeds_key:
        if not raw_seed:
            continue
        seed = Path(raw_seed)
        _add(seed)
        if os.name == "nt" and raw_seed.startswith(("\\\\", "//")):
            continue
        cur = _fast_resolve(seed)
        for anc in (cur, *cur.parents):
            dot_git = anc / ".git"
            if not _lexists(dot_git) or is_reparse_or_symlink(dot_git):
                continue
            _add(anc)
            try:
                st_dg = os.lstat(dot_git)
            except OSError:
                break
            if stat.S_ISDIR(st_dg.st_mode):
                _add_linked_worktrees_from_common_dir(_fast_resolve(dot_git))
            elif stat.S_ISREG(st_dg.st_mode):
                lines = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()
                if lines and lines[0].strip().lower().startswith("gitdir:"):
                    raw_gd = lines[0].split(":", 1)[1].strip()
                    if raw_gd and not _is_offhost_unc(raw_gd, anc):
                        gd = Path(raw_gd)
                        if not gd.is_absolute():
                            gd = _fast_resolve(anc / gd)
                        _add(gd)
                        cd_file = gd / "commondir"
                        if _lexists(cd_file) and not is_reparse_or_symlink(cd_file) and cd_file.is_file():
                            raw_cd = cd_file.read_text(encoding="utf-8", errors="replace").strip()
                            if raw_cd and not _is_offhost_unc(raw_cd, gd):
                                cd = Path(raw_cd)
                                cd = _fast_resolve(gd / cd) if not cd.is_absolute() else _fast_resolve(cd)
                                _add_linked_worktrees_from_common_dir(cd)
            break
    return tuple(roots)


def _discover_checkout_roots_no_git(*seeds: Path | None) -> tuple[Path, ...]:
    key = tuple(str(s) for s in (Path.cwd(), REPO_ROOT, *seeds) if s is not None)
    return _discover_checkout_roots_cached(key)


def _is_inside_any(path: Path, roots: tuple[Path, ...]) -> bool:
    res = _fast_resolve(path)
    for rr in roots:
        if res == rr or res.is_relative_to(rr):
            return True
    return False


@functools.lru_cache(maxsize=64)
def _sanitize_trusted_path_cached(repo_root_str: str, cwd_str: str, src: str) -> str:
    forbidden = _discover_checkout_roots_no_git(Path(repo_root_str), Path(cwd_str))
    kept: list[str] = []
    for raw_dir in src.split(os.pathsep):
        d = raw_dir.strip().strip('"')
        if not d or d in {".", "./", ".\\"}:
            continue
        if os.name == "nt" and d.startswith(("\\\\", "//")):
            continue
        dp = Path(d)
        if not dp.is_absolute() or _is_inside_any(dp, forbidden):
            continue
        res_dp = _fast_resolve(dp)
        if os.name != "nt" and _lexists(res_dp) and _is_posix_world_writable(res_dp):
            continue
        kept.append(str(res_dp))
    return os.pathsep.join(kept)


def sanitize_trusted_path(repo_root: Path = REPO_ROOT, raw_path: str | None = None) -> str:
    src = os.environ.get("PATH", "") if raw_path is None else raw_path
    return _sanitize_trusted_path_cached(str(repo_root), str(Path.cwd()), src)


def which_trusted_external(names: tuple[str, ...], repo_root: Path = REPO_ROOT) -> str | None:
    forbidden = _discover_checkout_roots_no_git(repo_root)
    clean_path = sanitize_trusted_path(repo_root)
    if not clean_path:
        return None
    if os.name == "nt":
        raw_exts = [e.strip().lower() for e in os.environ.get("PATHEXT", ".COM;.EXE").split(";") if e.strip()]
        pathext = tuple(e for e in raw_exts if e not in _FORBIDDEN_WIN_BATCH_EXTS) or (".exe", ".com")
    else:
        pathext = ("",)

    for d in clean_path.split(os.pathsep):
        if not d:
            continue
        dp = Path(d)
        if not dp.is_dir() or _is_posix_world_writable(dp):
            continue
        for name in names:
            name_sfx = Path(name).suffix.lower()
            if os.name == "nt" and name_sfx in _FORBIDDEN_WIN_BATCH_EXTS:
                continue
            if os.name != "nt" or name_sfx:
                cands = [dp / name]
            else:
                cands = [dp / f"{name}{ext}" for ext in pathext]
            for cand in cands:
                if os.name == "nt" and cand.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
                    continue
                if not _lexists(cand) or not cand.is_file():
                    continue
                if os.name != "nt" and not os.access(cand, os.X_OK):
                    continue
                try:
                    resolved = cand.resolve(strict=True)
                except OSError:
                    continue
                if os.name == "nt" and resolved.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
                    continue
                if _is_posix_world_writable(resolved) or _is_posix_world_writable(resolved.parent):
                    continue
                if not _is_inside_any(resolved, forbidden):
                    return str(resolved)
    return None


def _git_bin(repo_root: Path) -> str:
    found = which_trusted_external(("git.exe",) if os.name == "nt" else ("git",), repo_root=repo_root)
    if not found:
        raise RuntimeError("Trusted external `git` executable not found in PATH.")
    return found


_REPO_REDIRECT_GIT_ENV_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def _repo_git_dirs(repo_root: Path) -> tuple[Path, ...]:
    dirs: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        res = _fast_resolve(p)
        key = str(res).lower() if os.name == "nt" else str(res)
        if key not in seen:
            seen.add(key)
            dirs.append(res)

    cur = _fast_resolve(repo_root)
    for anc in (cur, *cur.parents):
        dot_git = anc / ".git"
        if not _lexists(dot_git) or is_reparse_or_symlink(dot_git):
            continue
        try:
            st_dg = os.lstat(dot_git)
        except OSError:
            break
        if stat.S_ISDIR(st_dg.st_mode):
            _add(dot_git)
        elif stat.S_ISREG(st_dg.st_mode):
            lines = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()
            if lines and lines[0].strip().lower().startswith("gitdir:"):
                raw_gd = lines[0].split(":", 1)[1].strip()
                if raw_gd and not _is_offhost_unc(raw_gd, anc):
                    gd = Path(raw_gd)
                    if not gd.is_absolute():
                        gd = anc / gd
                    if _lexists(gd) and not is_reparse_or_symlink(gd):
                        _add(gd)
                        cd_file = gd / "commondir"
                        if _lexists(cd_file) and not is_reparse_or_symlink(cd_file) and cd_file.is_file():
                            raw_cd = cd_file.read_text(encoding="utf-8", errors="replace").strip()
                            if raw_cd and not _is_offhost_unc(raw_cd, gd):
                                cd = Path(raw_cd)
                                cd = (gd / cd) if not cd.is_absolute() else cd
                                if _lexists(cd) and not is_reparse_or_symlink(cd):
                                    _add(cd)
        break
    return tuple(dirs)


def trusted_subproc_env(repo_root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = sanitize_trusted_path(repo_root)
    for key in _REPO_REDIRECT_GIT_ENV_KEYS:
        env.pop(key, None)
    # Strip caller-injected Git config/SSH askpass/Node loader overrides before spawning tools.
    for key in list(env):
        if key in _SANITIZED_ENV_EXACT or key.startswith(_SANITIZED_ENV_PREFIXES):
            env.pop(key, None)
    if "GIT_INDEX_FILE" in env:
        idx_s = env["GIT_INDEX_FILE"].strip()
        keep_idx = False
        if idx_s and not _is_offhost_unc(idx_s, repo_root):
            idx_path = Path(idx_s)
            if not idx_path.is_absolute():
                idx_path = repo_root / idx_path
            git_dirs = _repo_git_dirs(repo_root)
            if (
                git_dirs
                and not is_reparse_or_symlink(idx_path)
                and not is_reparse_or_symlink(idx_path.parent)
                and _is_inside_any(idx_path.parent, git_dirs)
            ):
                keep_idx = True
        if not keep_idx:
            env.pop("GIT_INDEX_FILE", None)
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _git(repo_root: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(
        [
            _git_bin(repo_root),
            "-c",
            "core.quotePath=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.sshCommand=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "diff.external=",
            *args,
        ],
        cwd=str(repo_root),
        env=trusted_subproc_env(repo_root),
        capture_output=True,
    )
    if check and proc.returncode != 0:
        err = redact_personal_paths(proc.stderr.decode("utf-8", errors="replace").strip())
        raise RuntimeError(f"git {' '.join(args)} failed (rc={proc.returncode}): {err}")
    return proc


def _git_empty_tree_oid(repo_root: Path) -> str:
    proc = subprocess.run(
        [_git_bin(repo_root), "-c", "core.fsmonitor=false", "hash-object", "-t", "tree", "--stdin"],
        cwd=str(repo_root),
        env=trusted_subproc_env(repo_root),
        input=b"",
        capture_output=True,
    )
    if proc.returncode == 0:
        oid = proc.stdout.decode("ascii", errors="replace").strip()
        if _HEX_OID_RE.fullmatch(oid):
            return oid
    return EMPTY_TREE_OID


def _git_tree_entry_mode(repo_root: Path, tree_ish: str, rel_path: str) -> str | None:
    if not tree_ish or _is_zero_oid(tree_ish) or tree_ish == EMPTY_TREE_OID:
        return None
    p = _git(repo_root, ["ls-tree", "-z", tree_ish, "--", f":(literal){rel_path}"], check=False)
    if p.returncode != 0:
        raise RuntimeError(f"Fail-closed: unable to inspect tree {tree_ish[:12]} for {redact_personal_paths(rel_path)!r}.")
    raw = p.stdout.strip(b"\x00")
    if not raw:
        return None
    first = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return first.split()[0] if first.split() else None


def _git_tree_has_path(repo_root: Path, tree_ish: str, rel_path: str) -> bool:
    return _git_tree_entry_mode(repo_root, tree_ish, rel_path) is not None


_WIN_RESERVED_DOS_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{d}" for d in (*range(1, 10), "\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{d}" for d in (*range(1, 10), "\u00b9", "\u00b2", "\u00b3")}
)
_WIN_INVALID_CHARS_RE = re.compile(r'[<>:"|?*]')


def _validate_safe_git_relpath(rel: str) -> str | None:
    if not rel:
        return "empty path"
    if any(ord(ch) < 32 for ch in rel):
        return "contains ASCII control character"
    if "\\" in rel:
        return "contains literal backslash (ambiguous cross-platform Git filename)"
    if rel.startswith("/") or ":" in rel:
        return "contains absolute, drive, or stream ':' token"
    for seg in rel.split("/"):
        if seg in {"", ".", ".."}:
            return f"contains unsafe path segment {seg!r}"
        if _WIN_INVALID_CHARS_RE.search(seg):
            return f"contains Windows-invalid filename character in {seg!r}"
        if seg.endswith((" ", ".")):
            return f"contains trailing space or period illegal on Windows in {seg!r}"
        stem = seg.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WIN_RESERVED_DOS_STEMS:
            return f"contains Windows reserved DOS device stem in {seg!r}"
    return None


def default_config() -> dict[str, Any]:
    return {
        "base_branch": "main",
        "micro_pr": {
            "max_reviewable_files": 20,
            "max_changed_lines": 800,
            "generated_mirror_prefixes": [
                {
                    "mirror_prefix": "plugin/smard-agent-flow/method/",
                    "canonical_prefix": "",
                }
            ],
            "audited_generated_files": [],
            "legacy_transition_branches": {},
        },
        "protected_paths": [
            "docs/decisions/ADR-",
            "REFERENCES/",
            "INTENT.md",
            "REPOSITORY-CONSTITUTION.md",
            "upstream_manifest.json",
        ],
        "append_only_ledgers": [
            {"path": "INTENT.md", "row_id_pattern": r"\bINTENT-\d{3,4}\b"},
            {"path": "BUG-TRIAGE-LEDGER.md", "row_id_pattern": r"\bEV-\d{3,4}\b"},
        ],
        "allowed_third_party_txt": [],
        "allowed_gitleaks_configs": [],
        "self_contained_exempt_files": [],
        "repository_identity": {
            "allowed_remote_slugs": [],
            "forbid_network_remotes": False,
        },
        "reviewer_gate": {
            "provider": "operator-local-env",
            "model": "",
            "effort": "max",
            "block_severities": ["P0", "P1", "P2"],
        },
    }


def load_config(
    repo_root: Path,
    mode: str = "worktree",
    target_sha: str = "HEAD",
    stage_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    cfg = default_config()
    raw_cfg: bytes | None = None
    if mode == "pre-commit" and stage_map is not None:
        oid = stage_map.get(".smard-guardrails.json")
        if oid:
            p = _git(repo_root, ["cat-file", "blob", oid], check=False)
            if p.returncode != 0:
                raise RuntimeError("Fail-closed: unable to read staged .smard-guardrails.json blob.")
            raw_cfg = p.stdout
    elif mode in {"pre-push", "ci"}:
        if _git_tree_has_path(repo_root, target_sha, ".smard-guardrails.json"):
            p = _git(repo_root, ["cat-file", "blob", f"{target_sha}:.smard-guardrails.json"], check=False)
            if p.returncode != 0:
                raise RuntimeError(f"Fail-closed: unable to read {target_sha[:12]}:.smard-guardrails.json blob.")
            raw_cfg = p.stdout
    else:
        cfg_path = repo_root / ".smard-guardrails.json"
        if _lexists(cfg_path):
            if is_reparse_or_symlink(cfg_path) or not cfg_path.is_file():
                raise RuntimeError("Fail-closed: .smard-guardrails.json must be a regular non-symlink file.")
            raw_cfg = cfg_path.read_bytes()

    if raw_cfg is None:
        return cfg
    if raw_cfg.startswith(b"\xef\xbb\xbf"):
        raise RuntimeError("Fail-closed: UTF-8 BOM is forbidden on .smard-guardrails.json.")
    try:
        loaded = strict_json_loads(raw_cfg.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError(f"Fail-closed: invalid .smard-guardrails.json ({exc})") from exc
    if not isinstance(loaded, dict):
        raise RuntimeError("Fail-closed: .smard-guardrails.json top-level value must be a JSON object.")

    for k, v in loaded.items():
        if isinstance(cfg.get(k), dict):
            if not isinstance(v, dict):
                raise RuntimeError(f"Fail-closed: .smard-guardrails.json key {k!r} must be a JSON object.")
            cfg[k].update(v)
        else:
            cfg[k] = v

    if not isinstance(cfg.get("base_branch"), str) or not str(cfg["base_branch"]).strip():
        raise RuntimeError("Fail-closed: .smard-guardrails.json 'base_branch' must be a non-empty string.")
    for list_key in ("protected_paths", "append_only_ledgers", "allowed_third_party_txt", "allowed_gitleaks_configs", "self_contained_exempt_files"):
        if not isinstance(cfg.get(list_key), list):
            raise RuntimeError(f"Fail-closed: .smard-guardrails.json {list_key!r} must be a JSON array.")
    m_cfg = cfg.get("micro_pr", {})
    for int_key in ("max_reviewable_files", "max_changed_lines"):
        iv = m_cfg.get(int_key)
        if type(iv) is not int or iv < 1:
            raise RuntimeError(f"Fail-closed: .smard-guardrails.json micro_pr.{int_key} must be a positive integer.")
    for m_list_key in ("generated_mirror_prefixes", "audited_generated_files"):
        if not isinstance(m_cfg.get(m_list_key), list):
            raise RuntimeError(f"Fail-closed: .smard-guardrails.json micro_pr.{m_list_key} must be a JSON array.")
    repo_id_cfg = cfg.get("repository_identity", {})
    if not isinstance(repo_id_cfg, dict):
        raise RuntimeError("Fail-closed: .smard-guardrails.json 'repository_identity' must be a JSON object.")
    slugs_val = repo_id_cfg.get("allowed_remote_slugs", [])
    if not isinstance(slugs_val, list):
        raise RuntimeError(
            "Fail-closed: .smard-guardrails.json repository_identity.allowed_remote_slugs must be an array of 'host/owner/repo' (or 'owner/repo') strings."
        )
    for raw_slug in slugs_val:
        if not _canonicalize_allowed_slug_entry(raw_slug):
            raise RuntimeError(
                f"Fail-closed: invalid repository_identity.allowed_remote_slugs entry {redact_personal_paths(str(raw_slug))!r} "
                "(expected canonical 'host/owner/repo' or 'owner/repo')."
            )
    if type(repo_id_cfg.get("forbid_network_remotes", False)) is not bool:
        raise RuntimeError(
            "Fail-closed: .smard-guardrails.json repository_identity.forbid_network_remotes must be a boolean."
        )
    return cfg


_SAFE_REMOTE_NAME_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_STRICT_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)
_STRICT_HTTPS_REMOTE_RE = re.compile(r"^https://([A-Za-z0-9.-]+)/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/?$")
_STRICT_SSH_URL_REMOTE_RE = re.compile(
    r"^ssh://(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/?$"
)
_STRICT_SSH_SCP_REMOTE_RE = re.compile(
    r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+):([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/?$"
)


def _format_validated_slug(host_raw: str, owner_raw: str, repo_raw: str) -> str:
    host = host_raw.strip().lower()
    if not _STRICT_HOST_RE.fullmatch(host):
        return ""
    owner = owner_raw.strip()
    repo = repo_raw.strip()
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if (
        not owner
        or not repo
        or owner in {".", ".."}
        or repo in {".", ".."}
        or not _SAFE_REMOTE_NAME_TOKEN_RE.fullmatch(owner)
        or not _SAFE_REMOTE_NAME_TOKEN_RE.fullmatch(repo)
    ):
        return ""
    return f"{host}/{owner}/{repo}".lower()


def _canonicalize_allowed_slug_entry(raw_item: Any) -> str:
    if not isinstance(raw_item, str):
        return ""
    s = raw_item.strip()
    if not s or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in s):
        return ""
    s_trimmed = s.strip("/")
    if not s_trimmed or "//" in s_trimmed:
        return ""
    parts = s_trimmed.split("/")
    if len(parts) == 2:
        return _format_validated_slug("github.com", parts[0], parts[1])
    if len(parts) == 3:
        return _format_validated_slug(parts[0], parts[1], parts[2])
    return ""


def parse_network_remote_slug(raw_url: str) -> tuple[bool, str]:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        return True, ""
    u = raw_url.strip()
    if not u:
        return False, ""
    m_https = _STRICT_HTTPS_REMOTE_RE.fullmatch(u)
    if m_https:
        return True, _format_validated_slug(m_https.group(1), m_https.group(2), m_https.group(3))
    m_ssh = _STRICT_SSH_URL_REMOTE_RE.fullmatch(u)
    if m_ssh:
        port_s = m_ssh.group(2)
        if port_s is not None and not (1 <= int(port_s) <= 65535):
            return True, ""
        return True, _format_validated_slug(m_ssh.group(1), m_ssh.group(3), m_ssh.group(4))
    m_scp = _STRICT_SSH_SCP_REMOTE_RE.fullmatch(u)
    if m_scp:
        return True, _format_validated_slug(m_scp.group(1), m_scp.group(2), m_scp.group(3))
    return True, ""


def _is_existing_local_filesystem_remote(raw_url: str, repo_root: Path) -> bool:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        return False
    u = raw_url.strip()
    if not u or u.startswith(("\\\\", "//")) or "://" in u or "::" in u:
        return False
    first_slash = min((idx for idx in (u.find("/"), u.find("\\")) if idx != -1), default=len(u))
    colon_idx = u.find(":")
    if colon_idx != -1:
        if not (os.name == "nt" and colon_idx == 1 and first_slash == 2 and u[0].isalpha()):
            return False
    cand = Path(u) if Path(u).is_absolute() else (repo_root / u)
    try:
        real_s = os.path.realpath(str(cand))
    except OSError:
        return False
    check_s = real_s
    if os.name == "nt" and check_s.startswith(("\\\\?\\", "\\\\.\\")):
        check_s = check_s[4:]
        if check_s.upper().startswith(("UNC\\", "UNC/")):
            return False
    if check_s.startswith(("\\\\", "//")):
        return False
    return os.path.isdir(real_s)


def _normalize_allowed_slugs(repo_id_obj: Any) -> set[str]:
    if not isinstance(repo_id_obj, dict):
        return set()
    raw_list = repo_id_obj.get("allowed_remote_slugs", [])
    if not isinstance(raw_list, list):
        raise RuntimeError("Fail-closed (remote-identity): allowed_remote_slugs must be a list.")
    out: set[str] = set()
    for item in raw_list:
        canon = _canonicalize_allowed_slug_entry(item)
        if not canon:
            raise RuntimeError(
                f"Fail-closed (remote-identity): invalid allowed_remote_slugs entry {redact_personal_paths(str(item))!r}."
            )
        out.add(canon)
    return out


def _collect_trusted_baseline_cfgs_for_identity(repo_root: Path) -> list[dict[str, Any]]:
    candidates: list[str] = []
    sym = _git(repo_root, ["symbolic-ref", "-q", "refs/remotes/origin/HEAD"], check=False)
    if sym.returncode == 0:
        sym_ref = sym.stdout.decode("utf-8", errors="replace").strip()
        if sym_ref.startswith("refs/remotes/origin/"):
            candidates.append(sym_ref)
    candidates.extend(
        [
            "refs/remotes/origin/main",
            "refs/remotes/origin/master",
            "refs/heads/main",
            "refs/heads/master",
        ]
    )
    out: list[dict[str, Any]] = []
    seen_shas: set[str] = set()
    for cand_ref in dict.fromkeys(candidates):
        p_b = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{cand_ref}^{{commit}}"], check=False)
        if p_b.returncode == 0:
            b_sha = p_b.stdout.decode("ascii", errors="replace").strip()
            if b_sha and b_sha not in seen_shas:
                seen_shas.add(b_sha)
                out.append(load_config(repo_root, mode="ci", target_sha=b_sha))
    return out


def verify_remote_target_identity(
    repo_root: Path,
    remote_name: str,
    remote_url: str = "",
    target_sha: str = "HEAD",
) -> None:
    t_ref = target_sha.strip() or "HEAD"
    has_commit = (
        not _is_zero_oid(t_ref)
        and _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{t_ref}^{{commit}}"], check=False).returncode
        == 0
    )
    target_cfg = load_config(repo_root, mode="pre-push", target_sha=t_ref) if has_commit else load_config(repo_root, mode="worktree")
    wt_cfg = load_config(repo_root, mode="worktree")
    base_cfgs = _collect_trusted_baseline_cfgs_for_identity(repo_root)

    all_cfgs = [*base_cfgs, wt_cfg, target_cfg]
    forbid_net = any(bool(c.get("repository_identity", {}).get("forbid_network_remotes", False)) for c in all_cfgs)

    cur_slugs = _normalize_allowed_slugs(target_cfg.get("repository_identity", {}))
    wt_slugs = _normalize_allowed_slugs(wt_cfg.get("repository_identity", {}))
    base_slug_sets = [s for s in (_normalize_allowed_slugs(c.get("repository_identity", {})) for c in base_cfgs) if s]

    if base_slug_sets and has_commit and not cur_slugs:
        raise RuntimeError(
            "Fail-closed (remote-identity): target commit dropped baseline repository_identity.allowed_remote_slugs."
        )

    non_empty_sets = [*base_slug_sets, *(s for s in (wt_slugs, cur_slugs) if s)]
    if non_empty_sets:
        effective_slugs = set(non_empty_sets[0])
        for s_other in non_empty_sets[1:]:
            effective_slugs &= s_other
        if not effective_slugs:
            raise RuntimeError(
                "Fail-closed (remote-identity): conflicting repository_identity.allowed_remote_slugs across baseline, worktree, and target commit."
            )
    else:
        effective_slugs = set()

    if not forbid_net and not effective_slugs:
        return

    urls_to_check: list[str] = []
    if remote_url.strip():
        urls_to_check.append(remote_url.strip())
    rn = remote_name.strip()
    if rn:
        found_configured = False
        if _SAFE_REMOTE_NAME_TOKEN_RE.fullmatch(rn):
            p_push = _git(repo_root, ["remote", "get-url", "--push", "--all", "--", rn], check=False)
            if p_push.returncode == 0:
                for line in p_push.stdout.decode("utf-8", errors="replace").splitlines():
                    if line.strip():
                        urls_to_check.append(line.strip())
                        found_configured = True
            for cfg_key in (f"remote.{rn}.url", f"remote.{rn}.pushurl"):
                p_u = _git(repo_root, ["config", "--get-all", cfg_key], check=False)
                if p_u.returncode == 0:
                    for line in p_u.stdout.decode("utf-8", errors="replace").splitlines():
                        if line.strip():
                            urls_to_check.append(line.strip())
                            found_configured = True
        if not found_configured and not remote_url.strip():
            urls_to_check.append(rn)

    if not urls_to_check:
        raise RuntimeError(
            "Fail-closed (remote-identity): unable to resolve destination remote URL for pinned repository_identity verification."
        )

    for u in dict.fromkeys(urls_to_check):
        if _is_existing_local_filesystem_remote(u, repo_root):
            continue
        if forbid_net:
            raise RuntimeError(
                "Fail-closed (remote-identity): network remote push is forbidden by repository_identity.forbid_network_remotes."
            )
        _, slug = parse_network_remote_slug(u)
        if not slug or (effective_slugs and slug not in effective_slugs):
            raise RuntimeError(
                f"Fail-closed (remote-identity): remote {redact_personal_paths(rn or '<url>')!r} targets {slug or '<disallowed-or-noncanonical-remote>'!r}, "
                f"violating pinned repository_identity {sorted(effective_slugs)!r}."
            )


def resolve_target_sha(repo_root: Path, target_ref: str) -> str:
    ref = target_ref.strip() or "HEAD"
    p = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"], check=False)
    if p.returncode != 0:
        raise RuntimeError(f"Fail-closed: unable to resolve target revision {redact_personal_paths(ref)!r} to a commit.")
    return p.stdout.decode("ascii", errors="replace").strip()


def resolve_base_ref(
    repo_root: Path,
    explicit_base: str,
    target_sha: str,
    cfg: dict[str, Any],
    exact_base: bool = False,
    target_branch: str = "",
) -> str:
    empty_oid = _git_empty_tree_oid(repo_root)
    if explicit_base.strip():
        eb = explicit_base.strip()
        if _is_zero_oid(eb) or eb == empty_oid:
            return empty_oid
        p = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{eb}^{{commit}}"], check=False)
        if p.returncode != 0:
            raise RuntimeError(f"Fail-closed: explicit base revision {redact_personal_paths(eb)!r} could not be resolved.")
        base_sha = p.stdout.decode("ascii", errors="replace").strip()
        if exact_base:
            anc = _git(repo_root, ["merge-base", "--is-ancestor", "--", base_sha, target_sha], check=False)
            if anc.returncode != 0:
                raise RuntimeError(
                    f"Fail-closed: non-fast-forward history rewind detected ({base_sha[:12]} is not an ancestor of {target_sha[:12]})."
                )
            if base_sha == target_sha:
                p_prev = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{target_sha}~1^{{commit}}"], check=False)
                return p_prev.stdout.decode("ascii", errors="replace").strip() if p_prev.returncode == 0 else empty_oid
            return base_sha
        mb = _git(repo_root, ["merge-base", "--", base_sha, target_sha], check=False)
        resolved = mb.stdout.decode("ascii", errors="replace").strip() if (mb.returncode == 0 and mb.stdout.strip()) else base_sha
        if resolved == target_sha:
            p_prev = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{target_sha}~1^{{commit}}"], check=False)
            return p_prev.stdout.decode("ascii", errors="replace").strip() if p_prev.returncode == 0 else empty_oid
        return resolved

    gh_before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
    if gh_before:
        if _is_zero_oid(gh_before):
            return empty_oid
        p = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{gh_before}^{{commit}}"], check=False)
        if p.returncode != 0:
            raise RuntimeError(
                f"Fail-closed: GITHUB_EVENT_BEFORE ({gh_before[:12]}) is not available locally; fetch full history (fetch-depth: 0)."
            )
        before_sha = p.stdout.decode("ascii", errors="replace").strip()
        anc = _git(repo_root, ["merge-base", "--is-ancestor", "--", before_sha, target_sha], check=False)
        if anc.returncode != 0:
            raise RuntimeError(
                f"Fail-closed: non-fast-forward push rewind detected ({before_sha[:12]} is not an ancestor of {target_sha[:12]})."
            )
        if before_sha == target_sha:
            p_prev = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{target_sha}~1^{{commit}}"], check=False)
            return p_prev.stdout.decode("ascii", errors="replace").strip() if p_prev.returncode == 0 else empty_oid
        return before_sha

    candidates: list[str] = []
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base and _is_safe_branch_token(gh_base):
        candidates.extend([f"refs/remotes/origin/{gh_base}", f"refs/heads/{gh_base}"])

    active_branch = current_branch_name(repo_root, explicit_branch=target_branch)
    sym = _git(repo_root, ["symbolic-ref", "-q", "refs/remotes/origin/HEAD"], check=False)
    if sym.returncode == 0:
        sym_ref = sym.stdout.decode("utf-8", errors="replace").strip()
        if sym_ref.startswith("refs/remotes/origin/"):
            candidates.append(sym_ref)
    candidates.append("refs/remotes/origin/main")
    if active_branch != "main":
        candidates.append("refs/heads/main")

    raw_cfg_base = str(cfg.get("base_branch", "main")).strip() or "main"
    cfg_base = raw_cfg_base if _is_safe_branch_token(raw_cfg_base) else "main"
    if cfg_base != "main":
        candidates.append(f"refs/remotes/origin/{cfg_base}")
        if active_branch != cfg_base:
            candidates.append(f"refs/heads/{cfg_base}")

    for cand in candidates:
        p = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{cand}^{{commit}}"], check=False)
        if p.returncode == 0:
            sha = p.stdout.decode("ascii", errors="replace").strip()
            mb = _git(repo_root, ["merge-base", "--", sha, target_sha], check=False)
            resolved = mb.stdout.decode("ascii", errors="replace").strip() if (mb.returncode == 0 and mb.stdout.strip()) else sha
            if resolved == target_sha:
                p_prev = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{target_sha}~1^{{commit}}"], check=False)
                return p_prev.stdout.decode("ascii", errors="replace").strip() if p_prev.returncode == 0 else empty_oid
            return resolved

    if active_branch in {"main", cfg_base}:
        p_prev = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{target_sha}~1^{{commit}}"], check=False)
        return p_prev.stdout.decode("ascii", errors="replace").strip() if p_prev.returncode == 0 else empty_oid

    raise RuntimeError(
        f"Fail-closed: base branch {cfg_base!r} is not available locally; fetch origin/{cfg_base} or pass --base-ref."
    )


def current_branch_name(repo_root: Path, explicit_branch: str = "") -> str:
    if explicit_branch.strip():
        b = explicit_branch.strip()
        return b[len("refs/heads/") :] if b.startswith("refs/heads/") else b
    gh_head = os.environ.get("GITHUB_HEAD_REF", "").strip()
    if gh_head:
        return gh_head
    p = _git(repo_root, ["branch", "--show-current"], check=False)
    return p.stdout.decode("utf-8", errors="replace").strip() if p.returncode == 0 else ""


def _git_blob_oid_of_bytes(raw: bytes, sha256: bool = False) -> str:
    h = hashlib.sha256() if sha256 else hashlib.sha1()
    h.update(f"blob {len(raw)}\x00".encode("ascii"))
    h.update(raw)
    return h.hexdigest()


def _is_founding_main_still_current(
    repo_root: Path,
    founding_sha: str = _FOUNDING_MAIN_SHA,
) -> bool:
    for ref in ("refs/remotes/origin/main", "refs/heads/main"):
        p = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"], check=False)
        if p.returncode == 0:
            ref_sha = p.stdout.decode("ascii", errors="replace").strip()
            return ref_sha == founding_sha
    return False


def _git_blob_bytes(
    repo_root: Path,
    mode: str,
    rel_path: str,
    target_sha: str,
    stage_map: dict[str, str],
) -> bytes | None:
    if _validate_safe_git_relpath(rel_path) is not None:
        return None
    if mode == "pre-commit":
        oid = stage_map.get(rel_path)
        if not oid:
            return None
        p = _git(repo_root, ["cat-file", "blob", oid], check=False)
        if p.returncode != 0:
            raise RuntimeError(f"Fail-closed: unable to read staged blob for {redact_personal_paths(rel_path)!r}")
        return p.stdout
    if not _git_tree_has_path(repo_root, target_sha, rel_path):
        return None
    p = _git(repo_root, ["cat-file", "blob", f"{target_sha}:{rel_path}"], check=False)
    if p.returncode != 0:
        raise RuntimeError(f"Fail-closed: unable to read {target_sha[:12]}:{redact_personal_paths(rel_path)}")
    return p.stdout


def _has_conflict_markers(text: str, rel_path: str) -> int | None:
    fence_char = ""
    fence_len = 0
    in_conflict = False
    is_md = rel_path.lower().endswith(".md")
    for idx, line in enumerate(text.splitlines(), 1):
        if is_md:
            if fence_char:
                if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                    fence_char = ""
                    fence_len = 0
                continue
            m_open = _FENCE_OPEN_RE.match(line)
            if m_open:
                tok = m_open.group(1) or m_open.group(2)
                fence_char = tok[0]
                fence_len = len(tok)
                continue
        if _CONFLICT_START_RE.match(line):
            in_conflict = True
            return idx
        if _CONFLICT_END_RE.match(line):
            return idx
        if _CONFLICT_MID_RE.match(line) and (in_conflict or not is_md):
            return idx
    return None


def _effective_python_loc(tree: ast.AST, source: str) -> int:
    doc_expr_ids: set[int] = set()
    pure_doc_lines: set[int] = set()
    other_stmt_lines: set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    doc_expr_ids.add(id(node.body[0]))
                    start = getattr(node.body[0], "lineno", 0)
                    end = getattr(node.body[0], "end_lineno", start)
                    pure_doc_lines.update(range(start, end + 1))

    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and id(node) not in doc_expr_ids:
            ln = getattr(node, "lineno", 0)
            if ln:
                other_stmt_lines.add(ln)

    pure_doc_lines -= other_stmt_lines
    count = 0
    for lineno, raw in enumerate(source.splitlines(), 1):
        if lineno in pure_doc_lines:
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        count += 1
    return count


def _satisfies_required_import(imported_modules: set[str], req_imp: str) -> bool:
    for mod in imported_modules:
        if mod == req_imp or mod.startswith(req_imp + "."):
            return True
    return False


def _parse_manifest_adapter_map(raw_bytes: bytes | None, label: str, errors: list[str], fail_on_error: bool) -> dict[str, dict[str, Any]]:
    if raw_bytes is None:
        return {}
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        if fail_on_error:
            errors.append(f"{label}: UTF-8 BOM is forbidden on JSON manifests")
        return {}
    try:
        manifest = strict_json_loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        if fail_on_error:
            errors.append(f"{label}: invalid JSON ({exc})")
        return {}
    if not isinstance(manifest, dict):
        if fail_on_error:
            errors.append(f"{label}: top-level value must be a JSON object")
        return {}
    raw_adapters = manifest.get("adapters", [])
    if not isinstance(raw_adapters, list):
        if fail_on_error:
            errors.append(f"{label}: 'adapters' must be a JSON array of objects")
        return {}
    out: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_adapters):
        if not isinstance(entry, dict):
            if fail_on_error:
                errors.append(f"{label}: adapters[{idx}] must be a JSON object")
            continue
        rel = str(entry.get("path", "")).strip()
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel or _validate_safe_git_relpath(rel) is not None:
            if fail_on_error:
                errors.append(f"{label}: unsafe adapter path {redact_personal_paths(rel)!r}")
            continue
        out[rel] = entry
    return out


def _check_upstream_manifest_adapters(
    repo_root: Path,
    mode: str,
    target_sha: str,
    stage_map: dict[str, str],
    changed_files: set[str],
    errors: list[str],
    resolved_base: str = "",
    base_commit_ok: bool = False,
) -> None:
    cur_bytes = _git_blob_bytes(repo_root, mode, "upstream_manifest.json", target_sha, stage_map)
    base_bytes = (
        _git_blob_bytes(repo_root, "ci", "upstream_manifest.json", resolved_base, {})
        if (base_commit_ok and _git_tree_has_path(repo_root, resolved_base, "upstream_manifest.json"))
        else None
    )
    if cur_bytes is None and base_bytes is None:
        return

    cur_map = _parse_manifest_adapter_map(cur_bytes, "upstream_manifest.json", errors, fail_on_error=True)
    base_map = _parse_manifest_adapter_map(base_bytes, "base upstream_manifest.json", errors, fail_on_error=False)
    all_adapter_paths = sorted(set(base_map.keys()) | set(cur_map.keys()))
    manifest_changed = "upstream_manifest.json" in changed_files

    for rel in all_adapter_paths:
        if rel in base_map and rel not in cur_map:
            errors.append(f"upstream_manifest.json: removing ratified baseline adapter entry {rel!r} is forbidden without superseding baseline")
            entry = base_map[rel]
        elif rel in base_map and rel in cur_map:
            cur_entry = cur_map[rel]
            base_entry = base_map[rel]
            entry = dict(cur_entry)
            b_loc = base_entry.get("max_loc", 180)
            c_loc = cur_entry.get("max_loc", 180)
            if type(b_loc) is int and 1 <= b_loc <= 180 and type(c_loc) is int and c_loc > b_loc:
                errors.append(f"{rel}: increasing baseline thin-adapter max_loc ({b_loc} -> {c_loc}) is forbidden")
                entry["max_loc"] = b_loc
            b_req = str(base_entry.get("required_import") or "").strip()
            c_req = str(cur_entry.get("required_import") or "").strip()
            if b_req and c_req != b_req:
                errors.append(
                    f"{rel}: changing ratified baseline thin-adapter required_import ({b_req!r} -> {c_req!r}) is forbidden"
                )
                entry["required_import"] = b_req
        else:
            entry = cur_map[rel]

        if not manifest_changed and changed_files and rel not in changed_files:
            continue
        if not rel.lower().endswith(".py"):
            continue
        raw_max_loc = entry.get("max_loc", 180)
        if type(raw_max_loc) is not int or raw_max_loc < 1 or raw_max_loc > 180:
            errors.append(f"{rel}: declared thin adapter max_loc={raw_max_loc!r} violates mandatory 1..180 integer LOC ceiling")
            max_loc = 180
        else:
            max_loc = raw_max_loc
        req_imp = str(entry.get("required_import", "")).strip()
        if not req_imp:
            errors.append(f"{rel}: declared thin adapter in upstream_manifest.json must specify a non-empty required_import")
        raw_src = _git_blob_bytes(repo_root, mode, rel, target_sha, stage_map)
        if raw_src is None:
            errors.append(f"{rel}: declared thin adapter in upstream_manifest.json is missing from Git tree/index")
            continue
        src = raw_src.decode("utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            errors.append(f"{rel}: Python syntax error ({exc})")
            continue
        eff = _effective_python_loc(tree, src)
        if eff > max_loc:
            errors.append(f"{rel}: thin adapter has {eff} effective LOC, exceeding max_loc={max_loc}")
        if req_imp:
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and getattr(node, "level", 0) == 0 and node.module:
                    imported.add(node.module)
                    for alias in node.names:
                        imported.add(f"{node.module}.{alias.name}")
            if not _satisfies_required_import(imported, req_imp):
                errors.append(f"{rel}: thin adapter missing exact absolute required_import={req_imp!r}")


def _entry_mode_for_mode(
    repo_root: Path,
    mode: str,
    rel_path: str,
    target_sha: str,
    stage_modes: dict[str, str],
) -> str | None:
    if mode == "pre-commit":
        return stage_modes.get(rel_path)
    return _git_tree_entry_mode(repo_root, target_sha, rel_path)


def _verify_mirror_carveout(
    repo_root: Path,
    mode: str,
    rel_path: str,
    target_sha: str,
    stage_map: dict[str, str],
    mirrors: list[dict[str, str]],
    errors: list[str],
    resolved_base: str = "",
    stage_modes: dict[str, str] | None = None,
) -> bool:
    s_modes = stage_modes or {}
    all_mirror_norms = [
        str(m.get("mirror_prefix", "")).rstrip("/") + "/"
        for m in mirrors
        if isinstance(m, dict) and str(m.get("mirror_prefix", "")).strip("/")
    ]
    for item in mirrors:
        if not isinstance(item, dict):
            continue
        m_pref = str(item.get("mirror_prefix", ""))
        c_pref = str(item.get("canonical_prefix", ""))
        if not m_pref or _validate_safe_git_relpath(m_pref.rstrip("/")) is not None:
            continue
        if c_pref and _validate_safe_git_relpath(c_pref.rstrip("/")) is not None:
            errors.append(f".smard-guardrails.json: unsafe canonical_prefix {redact_personal_paths(c_pref)!r}")
            return False
        m_norm = m_pref.rstrip("/") + "/"
        c_norm = (c_pref.rstrip("/") + "/") if c_pref.strip("/") else ""
        if c_norm and (c_norm == m_norm or c_norm.startswith(m_norm) or m_norm.startswith(c_norm)):
            errors.append(
                f".smard-guardrails.json: mirror_prefix {redact_personal_paths(m_pref)!r} cannot equal or overlap "
                f"canonical_prefix {redact_personal_paths(c_pref)!r}"
            )
            return False
        if rel_path.startswith(m_norm):
            suffix = rel_path[len(m_norm) :]
            canonical_rel = f"{c_norm}{suffix}" if c_norm else suffix
            if canonical_rel == rel_path or any(canonical_rel.startswith(om) for om in all_mirror_norms):
                errors.append(
                    f"{rel_path}: mirror target {redact_personal_paths(canonical_rel)!r} cannot reside under any mirror_prefix"
                )
                return False
            if _validate_safe_git_relpath(canonical_rel) is not None:
                errors.append(f"{rel_path}: mirror resolves to unsafe canonical path {redact_personal_paths(canonical_rel)!r}")
                return False
            m_mode = _entry_mode_for_mode(repo_root, mode, rel_path, target_sha, s_modes)
            c_mode = _entry_mode_for_mode(repo_root, mode, canonical_rel, target_sha, s_modes)
            if m_mode == "120000" or c_mode == "120000":
                errors.append(f"{rel_path}: symlink mode (120000) is forbidden in mirror carve-out ({canonical_rel})")
                return False
            m_bytes = _git_blob_bytes(repo_root, mode, rel_path, target_sha, stage_map)
            c_bytes = _git_blob_bytes(repo_root, mode, canonical_rel, target_sha, stage_map)
            if m_bytes is None and c_bytes is None:
                if resolved_base and not _is_zero_oid(resolved_base) and resolved_base != EMPTY_TREE_OID:
                    base_m = _git_blob_bytes(repo_root, "ci", rel_path, resolved_base, {})
                    base_c = _git_blob_bytes(repo_root, "ci", canonical_rel, resolved_base, {})
                    if base_m is not None and base_c is not None and hashlib.sha256(base_m).digest() == hashlib.sha256(base_c).digest():
                        return True
                return False
            if m_bytes is None and c_bytes is not None:
                errors.append(f"{rel_path}: mirrored file was deleted while canonical {canonical_rel} still exists")
                return False
            if c_bytes is None:
                errors.append(f"{rel_path}: mirrored file has no canonical source at {canonical_rel}")
                return False
            if m_mode and c_mode and m_mode != c_mode:
                errors.append(f"{rel_path}: mirror Git file mode ({m_mode}) drifted from canonical {canonical_rel} ({c_mode})")
                return False
            if hashlib.sha256(m_bytes).digest() != hashlib.sha256(c_bytes).digest():
                errors.append(f"{rel_path}: mirror SHA-256 drifted from canonical {canonical_rel}")
                return False
            return True
    return False


def _extract_ledger_historical_rows(text: str, row_re: re.Pattern[str]) -> list[str]:
    rows: list[str] = []
    fence_char = ""
    fence_len = 0
    in_html_comment_block = False
    for raw_line in text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if fence_char:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                fence_char = ""
                fence_len = 0
            continue
        m_open = _FENCE_OPEN_RE.match(line)
        if not in_html_comment_block and m_open:
            tok = m_open.group(1) or m_open.group(2)
            fence_char = tok[0]
            fence_len = len(tok)
            continue

        buf: list[str] = []
        pos = 0
        n = len(line)
        saw_comment = in_html_comment_block
        while pos < n:
            if in_html_comment_block:
                end_i = line.find("-->", pos)
                if end_i == -1:
                    pos = n
                else:
                    in_html_comment_block = False
                    pos = end_i + 3
            else:
                start_i = line.find("<!--", pos)
                if start_i == -1:
                    buf.append(line[pos:])
                    pos = n
                else:
                    saw_comment = True
                    buf.append(line[pos:start_i])
                    in_html_comment_block = True
                    pos = start_i + 4
        clean_line = "".join(buf)
        if saw_comment and not clean_line.strip():
            continue
        if row_re.search(clean_line):
            rows.append(line)
    return rows


def _compile_safe_ledger_regex(pat_str: str) -> re.Pattern[str]:
    if len(pat_str) > 128 or _UNSAFE_LEDGER_REGEX_RE.search(pat_str):
        raise ValueError(f"Unsafe or overly complex append-only ledger row_id_pattern: {pat_str!r}")
    return re.compile(pat_str)


def _merge_baseline_protections(
    active_cfg: dict[str, Any],
    base_cfg: dict[str, Any] | None,
) -> tuple[list[str], list[dict[str, str]]]:
    const_cfg = default_config()
    prot: list[str] = []
    for src in (const_cfg, base_cfg or {}, active_cfg):
        for p in src.get("protected_paths", []):
            ps = str(p)
            if ps and ps not in prot:
                prot.append(ps)

    ledgers: list[dict[str, str]] = []
    seen_ledgers: set[tuple[str, str]] = set()
    for src in (const_cfg, base_cfg or {}):
        for item in src.get("append_only_ledgers", []):
            if not isinstance(item, dict):
                continue
            lp = str(item.get("path", "")).strip()
            rp = str(item.get("row_id_pattern", "")).strip()
            if lp and rp and (lp, rp) not in seen_ledgers:
                seen_ledgers.add((lp, rp))
                ledgers.append({"path": lp, "row_id_pattern": rp})
    return prot, ledgers


def _is_protected_artifact(rel: str, protected_prefixes: list[str], ledger_paths: set[str]) -> str | None:
    for prot in protected_prefixes:
        if rel == prot or rel.startswith(prot):
            return prot
    if rel in ledger_paths:
        return rel
    return None


def _scan_text_for_personal_paths(text: str, rel: str, errors: list[str]) -> None:
    for line_no, line in enumerate(text.splitlines(), 1):
        for label, pat in _FORBIDDEN_PATH_PATTERNS:
            if pat.search(line):
                errors.append(
                    f"{rel}:{line_no}: hardcoded {label} (<redacted-personal-path>) violates 100% self-contained repository rule"
                )
                return


def _validate_3a_receipt_bytes(raw: bytes) -> str | None:
    """Validate a 3A *.receipt.json payload against the canonical .smard-drift-policy schema.

    Args:
      raw: Raw UTF-8 bytes of the receipt JSON file.

    Returns:
      An error description string when invalid, or None when valid.
    """
    try:
        data = strict_json_loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        return f"invalid 3A receipt JSON ({exc})"
    if not isinstance(data, dict):
        return "3A receipt payload must be a JSON object"
    for sha_key in ("draft_sha256", "promoted_sha256"):
        val = data.get(sha_key)
        if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
            return f"3A receipt field '{sha_key}' must be a lowercase 64-hex SHA-256 string"
    for req_str in ("nonce", "promoted_at_utc"):
        val = data.get(req_str)
        if not isinstance(val, str) or not val.strip():
            return f"3A receipt field '{req_str}' must be a non-empty string"
    if data.get("mode") not in _RECEIPT_3A_MODES:
        return f"3A receipt field 'mode' must be one of {sorted(_RECEIPT_3A_MODES)}"
    return None


def _check_draft_quarantine_entry(
    rel: str,
    raw: bytes,
    errors: list[str],
    known_spec_paths: set[str] | frozenset[str] = frozenset(),
) -> None:
    """Enforce baseline specs/drafts/ quarantine and 3A receipt presence on promoted specs.

    Args:
      rel: Repository-relative POSIX path of the added or modified file.
      raw: Raw Git blob bytes being validated.
      errors: Mutable accumulator receiving human-readable failure messages.
      known_spec_paths: Lowercase POSIX paths present in the reviewed tree/index.
    """
    rel_norm = rel.replace("\\", "/")
    low_norm = rel_norm.lower()
    name_low = Path(rel_norm).name.lower()
    if Path(name_low).stem.endswith("-draft") and not low_norm.startswith("specs/drafts/"):
        errors.append(f"{rel}: draft artifact *-DRAFT.* must remain quarantined under specs/drafts/")
        return
    if not low_norm.startswith("specs/") or low_norm.startswith(("specs/drafts/", "specs/receipts/")):
        return
    if name_low.endswith(".receipt.json"):
        rcpt_err = _validate_3a_receipt_bytes(raw)
        if rcpt_err is not None:
            errors.append(f"{rel}: {rcpt_err}")
        return
    sidecar_low = Path(low_norm).with_suffix(".receipt.json").as_posix()
    if sidecar_low in known_spec_paths:
        return
    text = raw.decode("utf-8", errors="ignore")
    if not _RECEIPT_3A_RE.search(text):
        errors.append(f"{rel}: promoted file under specs/ requires a 64-hex 3A ratification receipt or sidecar")


def _load_drift_policy_doc(repo_root: Path) -> dict[str, Any]:
    """Load .smard-drift-policy.json best-effort, returning {} when absent."""
    try:
        cand = repo_root / ".smard-drift-policy.json"
        if not (_lexists(cand) and not is_reparse_or_symlink(cand) and cand.is_file()):
            return {}
        data = strict_json_loads(cand.read_bytes().decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}

def _find_denial_tests(text: str) -> frozenset[str]:
    """Collect test_denial_*/test_forbid_* function names defined in Python source."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return frozenset()
    found = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith(("test_denial_", "test_forbid_"))}
    return frozenset(found)

def _check_denial_skip_in_text(rel: str, text: str, errors: list[str]) -> None:
    """Reject skip or expectedFailure markers on denial tests inside one Python blob."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith(("test_denial_", "test_forbid_")):
            continue
        for dec in node.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            label = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
            if label in ("skip", "skipIf", "skipUnless", "expectedFailure"):
                errors.append(f"{rel}: denial test '{node.name}' must not carry a skip/expectedFailure marker")
        for sub in ast.walk(node):
            if isinstance(sub, ast.Raise) and isinstance(sub.exc, ast.Call):
                ef = sub.exc.func
                elbl = ef.attr if isinstance(ef, ast.Attribute) else (ef.id if isinstance(ef, ast.Name) else "")
                if elbl == "SkipTest":
                    errors.append(f"{rel}: denial test '{node.name}' must not raise SkipTest")

def _check_denial_removal(rel: str, old_text: str, new_text: str, errors: list[str]) -> None:
    """Reject removal of denial tests between base and reviewed blob text."""
    for name in sorted(_find_denial_tests(old_text) - _find_denial_tests(new_text)):
        errors.append(f"{rel}: denial test '{name}' was removed without operator approval")

def _check_barrel_encapsulation(rel: str, text: str, errors: list[str]) -> None:
    """Reject private _internal/__private imports (static or importlib) across boundaries."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    root = rel.replace("\\", "/").split("/")[0].lower()
    for node in ast.walk(tree):
        targets: list[tuple[list[str], bool]] = []
        if isinstance(node, ast.ImportFrom) and node.module:
            segs, names = node.module.split("."), [a.name for a in node.names]
            targets.append((segs, any(s.startswith("_") for s in segs[1:]) or any(n.split(".")[0].startswith("_") for n in names)))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                segs = alias.name.split(".")
                targets.append((segs, any(s.startswith("_") for s in segs[1:])))
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            fn = node.func
            lbl = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if lbl == "import_module":
                segs = node.args[0].value.split(".")
                targets.append((segs, any(s.startswith("_") for s in segs[1:])))
        for segs, hit in targets:
            if hit and segs and segs[0].lower() != root:
                errors.append(f"{rel}: private barrel import '{segs[0]}' crosses module boundary")

def _seed_existing_nonces(
    repo_root: Path, mode: str, target_sha: str, stage_map: dict[str, str], blobs: dict[str, bytes],
    seen_nonce: dict[str, str], errors: list[str],
) -> None:
    """Seed seen_nonce from both changed blobs and pre-existing *.receipt.json files."""
    sources: dict[str, bytes] = dict(blobs)
    if stage_map or (target_sha and target_sha != "INDEX"):
        for tracked in _all_tracked_paths_in_target(repo_root, mode, target_sha, stage_map):
            if tracked.replace("\\", "/").lower().endswith(".receipt.json") and tracked not in sources:
                raw_t = _git_blob_bytes(repo_root, mode, tracked, target_sha, stage_map)
                if raw_t is not None:
                    sources[tracked] = raw_t
    if repo_root.is_dir():
        for base_sub in ("specs", "docs/specs"):
            sub_dir = repo_root / base_sub
            if sub_dir.is_dir():
                for rcpt in sorted(sub_dir.rglob("*.receipt.json")):
                    rel_r = rcpt.relative_to(repo_root).as_posix()
                    if rel_r not in sources and rcpt.is_file():
                        sources[rel_r] = rcpt.read_bytes()
    for rel, raw in sorted(sources.items()):
        if not rel.replace("\\", "/").lower().endswith(".receipt.json"):
            continue
        try:
            nonce = strict_json_loads(raw.decode("utf-8")).get("nonce")
        except (UnicodeDecodeError, ValueError, AttributeError):
            continue
        if isinstance(nonce, str) and nonce:
            if nonce in seen_nonce:
                errors.append(f"{rel}: duplicate receipt nonce {nonce!r} already used by {seen_nonce[nonce]}")
            else:
                seen_nonce[nonce] = rel

def _check_three_zone_receipt_chain(
    repo_root: Path, mode: str, target_sha: str, stage_map: dict[str, str], changed_entries: list[tuple[str, str]],
    blobs: dict[str, bytes], errors: list[str], base_sha: str = "", base_ok: bool = False,
) -> None:
    """Enforce three zones, receipt hash match, nonce uniqueness, barrel, denial."""
    drift = _load_drift_policy_doc(repo_root)
    seen_nonce: dict[str, str] = {}
    _seed_existing_nonces(repo_root, mode, target_sha, stage_map, blobs, seen_nonce, errors)
    promoted: list[str] = []
    for status, rel in changed_entries:
        if status == "D":
            continue
        low = rel.replace("\\", "/").lower()
        in_z2 = low.startswith(("specs/", "docs/specs/"))
        in_excl = low.startswith(("specs/drafts/", "specs/receipts/", "docs/specs/drafts/", "docs/specs/receipts/"))
        if in_z2 and not in_excl and not low.endswith(".receipt.json"):
            promoted.append(rel)
    for rel in promoted:
        raw = blobs.get(rel)
        if raw is None:
            continue
        sidecar = Path(rel.replace("\\", "/")).with_suffix(".receipt.json").as_posix()
        receipt_raw = blobs.get(sidecar) or blobs.get(sidecar.lower()) or _git_blob_bytes(repo_root, mode, sidecar, target_sha, stage_map)
        if receipt_raw is None:
            errors.append(f"{rel}: missing sidecar 3A receipt '{sidecar}'")
            continue
        try:
            match = strict_json_loads(receipt_raw.decode("utf-8")).get("promoted_sha256") == hashlib.sha256(raw).hexdigest()
        except (UnicodeDecodeError, ValueError, AttributeError):
            match = False
        if not match:
            errors.append(f"{rel}: promoted_sha256 receipt does not match SHA-256 of promoted bytes")
    barrel_cfg = drift.get("barrel_encapsulation", {})
    barrel_on = isinstance(barrel_cfg, dict) and bool(barrel_cfg.get("enforced", False))
    for rel, raw in blobs.items():
        if not rel.lower().endswith(".py"):
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if barrel_on:
            _check_barrel_encapsulation(rel, text, errors)
        _check_denial_skip_in_text(rel, text, errors)
        if base_ok and rel.lower().startswith("tests/") and _git_tree_has_path(repo_root, base_sha, rel):
            old_raw = _git_blob_bytes(repo_root, "ci", rel, base_sha, {})
            if old_raw is not None:
                _check_denial_removal(rel, old_raw.decode("utf-8", errors="replace"), text, errors)

def _all_tracked_paths_in_target(repo_root: Path, mode: str, target_sha: str, stage_map: dict[str, str]) -> list[str]:
    if mode == "pre-commit":
        return sorted(stage_map.keys())
    proc = _git(repo_root, ["ls-tree", "-r", "--name-only", "-z", target_sha], check=False)
    if proc.returncode != 0:
        return []
    return sorted(p for p in proc.stdout.decode("utf-8", errors="surrogateescape").split("\x00") if p)


def run_guardrails(
    repo_root: Path = REPO_ROOT,
    mode: str = "pre-commit",
    base_ref: str = "",
    target_ref: str = "HEAD",
    target_branch: str = "",
    require_gitleaks: bool = False,
    exact_base: bool = False,
    remote_name: str = "",
    remote_url: str = "",
) -> tuple[bool, list[str], dict[str, Any]]:
    errors: list[str] = []
    stage_map: dict[str, str] = {}
    stage_modes: dict[str, str] = {}
    target_sha = "INDEX"
    resolved_base = ""

    if mode == "pre-commit":
        ls = _git(repo_root, ["ls-files", "--stage", "-z"])
        for chunk in ls.stdout.decode("utf-8", errors="surrogateescape").split("\x00"):
            if not chunk or "\t" not in chunk:
                continue
            meta, rel = chunk.split("\t", 1)
            parts = meta.split()
            if len(parts) >= 3 and parts[2] == "0":
                stage_modes[rel] = parts[0]
                stage_map[rel] = parts[1]
        cfg = load_config(repo_root, mode=mode, stage_map=stage_map)
        ns = _git(repo_root, ["diff", "--cached", "--name-status", "--no-renames", "-z"])
        p_head = _git(repo_root, ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"], check=False)
        resolved_base = (
            p_head.stdout.decode("ascii", errors="replace").strip()
            if p_head.returncode == 0
            else _git_empty_tree_oid(repo_root)
        )
    else:
        target_sha = resolve_target_sha(repo_root, target_ref)
        cfg = load_config(repo_root, mode=mode, target_sha=target_sha)
        if mode == "pre-push":
            try:
                verify_remote_target_identity(
                    repo_root,
                    remote_name.strip() or "origin",
                    remote_url,
                    target_sha=target_sha,
                )
            except (RuntimeError, ValueError) as exc:
                errors.append(redact_personal_paths(str(exc)))
        resolved_base = resolve_base_ref(
            repo_root,
            base_ref,
            target_sha,
            cfg,
            exact_base=exact_base,
            target_branch=target_branch,
        )
        ns = _git(repo_root, ["diff", "--name-status", "--no-renames", "-z", f"{resolved_base}..{target_sha}"])

    base_commit_ok = (
        _git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{resolved_base}^{{commit}}"], check=False).returncode
        == 0
    )
    base_cfg: dict[str, Any] = load_config(repo_root, mode="ci", target_sha=resolved_base) if base_commit_ok else default_config()

    protected_prefixes, ledger_cfgs = _merge_baseline_protections(cfg, base_cfg)
    ledger_paths = {item["path"] for item in ledger_cfgs}

    tokens = ns.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
    changed_entries: list[tuple[str, str]] = []
    i = 0
    while i + 1 < len(tokens):
        st = tokens[i].strip()
        rel = tokens[i + 1]
        if st and rel:
            changed_entries.append((st[0], rel))
        i += 2

    base_preexisting_txt: set[str] = set()
    if base_commit_ok:
        for base_rel in _all_tracked_paths_in_target(repo_root, "ci", resolved_base, {}):
            if Path(base_rel).suffix.lower() == ".txt":
                base_preexisting_txt.add(base_rel)
    allowed_txt = (
        ({str(p) for p in base_cfg.get("allowed_third_party_txt", [])} | base_preexisting_txt)
        & {str(p) for p in cfg.get("allowed_third_party_txt", [])}
    )
    allowed_gl_cfgs = (
        {str(p) for p in base_cfg.get("allowed_gitleaks_configs", [])}
        & {str(p) for p in cfg.get("allowed_gitleaks_configs", [])}
    )
    exempt_self = (
        {str(p) for p in base_cfg.get("self_contained_exempt_files", [])}
        & {str(p) for p in cfg.get("self_contained_exempt_files", [])}
    )

    for gl_sup in (".gitleaksignore", ".gitleaks.toml"):
        has_in_git = (gl_sup in stage_map) if mode == "pre-commit" else _git_tree_has_path(repo_root, target_sha, gl_sup)
        wt_sup = repo_root / gl_sup
        has_in_wt = _lexists(wt_sup)
        if (has_in_git or has_in_wt) and gl_sup not in allowed_gl_cfgs:
            errors.append(
                f"{gl_sup}: unapproved Gitleaks suppression/config file detected (must be ratified in base allowed_gitleaks_configs)"
            )

    changed_paths: set[str] = set()
    added_or_modified_blobs: list[tuple[str, bytes]] = []
    has_specs_change = any(r.replace("\\", "/").lower().startswith("specs/") for st, r in changed_entries if st != "D")
    known_spec_paths: set[str] = (
        {p.replace("\\", "/").lower() for p in _all_tracked_paths_in_target(repo_root, mode, target_sha, stage_map)}
        | {r.replace("\\", "/").lower() for st, r in changed_entries if st != "D"}
        if has_specs_change
        else set()
    )

    for status, rel in changed_entries:
        path_err = _validate_safe_git_relpath(rel)
        if path_err is not None:
            errors.append(f"{redact_personal_paths(rel)!r}: unsafe Git path ({path_err})")
            continue
        changed_paths.add(rel)

        prot_match = _is_protected_artifact(rel, protected_prefixes, ledger_paths)
        if status == "D":
            if prot_match is not None:
                errors.append(f"{rel}: deletion of protected artifact ({prot_match}) is forbidden")
            continue

        ext = Path(rel).suffix.lower()
        if ext == ".txt" and rel not in allowed_txt:
            errors.append(f"{rel}: .txt files are forbidden by house .md-only policy")

        raw = _git_blob_bytes(repo_root, mode, rel, target_sha, stage_map)
        if raw is None:
            errors.append(f"{rel}: unable to read reviewed Git blob")
            continue
        if len(raw) > MAX_FILE_BYTES:
            errors.append(f"{rel}: blob size {len(raw)} bytes exceeds 45 MB ceiling")
            continue

        entry_mode = _entry_mode_for_mode(repo_root, mode, rel, target_sha, stage_modes)
        if entry_mode == "120000":
            if prot_match is not None:
                errors.append(f"{rel}: replacing protected artifact ({prot_match}) with a symlink is forbidden")
            sym_target = raw.decode("utf-8", errors="replace")
            if "\x00" in sym_target or "\r" in sym_target or "\n" in sym_target:
                errors.append(f"{rel}: tracked symlink target contains control/newline characters")
            if sym_target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", sym_target):
                errors.append(f"{rel}: tracked symlink target must be relative, not absolute or drive-rooted")
            if ".." in sym_target.replace("\\", "/").split("/"):
                errors.append(f"{rel}: tracked symlink target must not traverse '..'")
            for label, pat in _FORBIDDEN_PATH_PATTERNS:
                if pat.search(sym_target):
                    errors.append(f"{rel}: symlink target contains {label} (<redacted-personal-path>)")
                    break
            continue

        added_or_modified_blobs.append((rel, raw))
        _check_draft_quarantine_entry(rel, raw, errors, known_spec_paths)

        if ext in _BINARY_EXTS and _is_genuine_binary_blob(raw):
            utf16_bin_check = _try_decode_utf16_text(raw)
            if utf16_bin_check is not None and rel not in exempt_self:
                _scan_text_for_personal_paths(utf16_bin_check, rel, errors)
            continue

        if b"\x00" in raw:
            if ext in _MANDATORY_UTF8_TEXT_EXTS or _is_skill_markdown(rel):
                errors.append(f"{rel}: NUL byte / non-UTF-8 encoding detected in mandatory UTF-8 text artifact")
            utf16_txt = _try_decode_utf16_text(raw)
            if utf16_txt is not None:
                conflict_line = _has_conflict_markers(utf16_txt, rel)
                if conflict_line is not None:
                    errors.append(f"{rel}:{conflict_line}: unresolved Git merge conflict marker")
                if rel not in exempt_self:
                    _scan_text_for_personal_paths(utf16_txt, rel, errors)
            else:
                stripped_nul = raw.replace(b"\x00", b"").decode("utf-8", errors="ignore")
                conflict_line = _has_conflict_markers(stripped_nul, rel)
                if conflict_line is not None:
                    errors.append(f"{rel}:{conflict_line}: unresolved Git merge conflict marker")
                if rel not in exempt_self:
                    _scan_text_for_personal_paths(stripped_nul, rel, errors)
            continue

        if (ext in _NO_BOM_EXTS or _is_skill_markdown(rel)) and raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: UTF-8 BOM is forbidden on {ext or 'SKILL.md'} artifacts")

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel}: file is not valid UTF-8 ({exc})")
            continue

        conflict_line = _has_conflict_markers(text, rel)
        if conflict_line is not None:
            errors.append(f"{rel}:{conflict_line}: unresolved Git merge conflict marker")

        if ext == ".json":
            try:
                strict_json_loads(text)
            except ValueError as exc:
                errors.append(f"{rel}: invalid strict JSON ({exc})")
        elif ext == ".toml":
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"{rel}: invalid TOML ({exc})")
        elif ext == ".py":
            try:
                ast.parse(text, filename=rel)
            except SyntaxError as exc:
                errors.append(f"{rel}: Python syntax error ({exc})")

        if rel not in exempt_self:
            _scan_text_for_personal_paths(text, rel, errors)

    _check_three_zone_receipt_chain(repo_root, mode, target_sha, stage_map, changed_entries,
        dict(added_or_modified_blobs), errors, resolved_base, base_commit_ok)

    if ".smard-guardrails.json" in changed_paths:
        for tracked_rel in _all_tracked_paths_in_target(repo_root, mode, target_sha, stage_map):
            if Path(tracked_rel).suffix.lower() == ".txt" and tracked_rel not in allowed_txt and tracked_rel not in changed_paths:
                errors.append(f"{tracked_rel}: tracked .txt file is no longer authorized by allowed_third_party_txt")

    if base_commit_ok:
        for ledger_cfg in ledger_cfgs:
            l_path = ledger_cfg["path"]
            pat_str = ledger_cfg["row_id_pattern"]
            if not l_path or not pat_str or l_path not in changed_paths:
                continue
            if not _git_tree_has_path(repo_root, resolved_base, l_path):
                continue
            prev_proc = _git(repo_root, ["cat-file", "blob", f"{resolved_base}:{l_path}"], check=False)
            if prev_proc.returncode != 0:
                errors.append(f"{l_path}: fail-closed — unable to read historical ledger blob from {resolved_base[:12]}")
                continue
            cur_bytes = _git_blob_bytes(repo_root, mode, l_path, target_sha, stage_map)
            if cur_bytes is None:
                errors.append(f"{l_path}: append-only ledger cannot be deleted or replaced with non-regular entry")
                continue
            try:
                row_re = _compile_safe_ledger_regex(pat_str)
            except (ValueError, re.error) as exc:
                errors.append(f"{l_path}: invalid append-only ledger row_id_pattern ({exc})")
                continue
            prev_rows = _extract_ledger_historical_rows(prev_proc.stdout.decode("utf-8", errors="replace"), row_re)
            cur_rows = _extract_ledger_historical_rows(cur_bytes.decode("utf-8", errors="replace"), row_re)
            if len(cur_rows) < len(prev_rows) or cur_rows[: len(prev_rows)] != prev_rows:
                errors.append(
                    f"{l_path}: append-only ledger historical rows were deleted, modified, or reordered "
                    f"(expected {len(prev_rows)} preserved prefix rows)"
                )

    _check_upstream_manifest_adapters(
        repo_root,
        mode,
        target_sha,
        stage_map,
        changed_paths,
        errors,
        resolved_base=resolved_base,
        base_commit_ok=base_commit_ok,
    )

    micro_cfg = cfg.get("micro_pr", {})
    base_micro = base_cfg.get("micro_pr", {})
    mirrors = base_micro.get("generated_mirror_prefixes", [])
    audited_gen = (
        {str(x) for x in base_micro.get("audited_generated_files", [])}
        & {str(x) for x in micro_cfg.get("audited_generated_files", [])}
    )
    branch = current_branch_name(repo_root, explicit_branch=target_branch)

    const_micro = default_config()["micro_pr"]
    active_cap_files = min(
        int(const_micro["max_reviewable_files"]),
        int(base_micro.get("max_reviewable_files", 20)),
        int(micro_cfg.get("max_reviewable_files", 20)),
    )
    active_cap_lines = min(
        int(const_micro["max_changed_lines"]),
        int(base_micro.get("max_changed_lines", 800)),
        int(micro_cfg.get("max_changed_lines", 800)),
    )
    transition_note = ""

    is_founding_pr11_inc = (
        branch == "feat/deterministic-hooks-ci-guardrails"
        and resolved_base == "4ad82c9bb1352f12bb5aab5345f8192400bc6a38"
    )
    if is_founding_pr11_inc or not (base_commit_ok and _git_tree_has_path(repo_root, resolved_base, "scripts/check_guardrails.py")):
        pinned_tuple = _IMMUTABLE_BOOTSTRAP_TRANSITIONS.get((branch, resolved_base))
        if pinned_tuple is not None:
            is_founding_main_push = (
                mode == "ci"
                and exact_base
                and branch == "main"
                and resolved_base == _FOUNDING_MAIN_SHA
            )
            if is_founding_main_push or (branch != "main" and _is_founding_main_still_current(repo_root)):
                active_cap_files, active_cap_lines, transition_note = pinned_tuple

    reviewable_files: list[str] = []
    reviewable_changed_lines = 0
    if mode in {"pre-push", "ci"}:
        numstat = _git(repo_root, ["diff", "--numstat", "--no-renames", "-z", f"{resolved_base}..{target_sha}"])
        raw_ns = numstat.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
        for rec in raw_ns:
            if not rec:
                continue
            parts = rec.split("\t", 2)
            if len(parts) != 3:
                continue
            adds_s, dels_s, rel = parts
            if _verify_mirror_carveout(
                repo_root,
                mode,
                rel,
                target_sha,
                stage_map,
                mirrors,
                errors,
                resolved_base=resolved_base,
                stage_modes=stage_modes,
            ):
                continue
            if rel in audited_gen:
                continue
            reviewable_files.append(rel)
            if adds_s.isdigit() and dels_s.isdigit():
                reviewable_changed_lines += int(adds_s) + int(dels_s)
            else:
                ext = Path(rel).suffix.lower()
                cur_b = _git_blob_bytes(repo_root, mode, rel, target_sha, stage_map)
                prev_b = (
                    _git_blob_bytes(repo_root, "ci", rel, resolved_base, {})
                    if (base_commit_ok and _git_tree_has_path(repo_root, resolved_base, rel))
                    else None
                )
                cur_is_text = (cur_b is not None and len(cur_b) > 0 and not _is_genuine_binary_blob(cur_b))
                prev_is_text = (prev_b is not None and len(prev_b) > 0 and not _is_genuine_binary_blob(prev_b))
                if cur_is_text or prev_is_text or ext not in _BINARY_EXTS:
                    if cur_is_text or prev_is_text:
                        errors.append(
                            f"{rel}: UTF-8 text file classified as binary by Git diff/gitattributes or extension "
                            "(binary disguise / -diff review bypass is forbidden)"
                        )
                    cur_lines = len(cur_b.split(b"\n")) if cur_b else 0
                    prev_lines = len(prev_b.split(b"\n")) if prev_b else 0
                    reviewable_changed_lines += cur_lines + prev_lines

        if len(reviewable_files) > active_cap_files:
            errors.append(
                f"micro-PR gate: {len(reviewable_files)} reviewable files exceed ceiling of {active_cap_files} "
                "(split into atomic stacked micro-PRs)"
            )
        if reviewable_changed_lines > active_cap_lines:
            errors.append(
                f"micro-PR gate: {reviewable_changed_lines} changed reviewable lines exceed ceiling of {active_cap_lines} "
                "(split into atomic stacked micro-PRs)"
            )
    else:
        for _, rel in changed_entries:
            _verify_mirror_carveout(
                repo_root,
                mode,
                rel,
                target_sha,
                stage_map,
                mirrors,
                errors,
                resolved_base=resolved_base,
                stage_modes=stage_modes,
            )

    gitleaks_bin = which_trusted_external(
        ("gitleaks.exe",) if os.name == "nt" else ("gitleaks",),
        repo_root=repo_root,
    )
    gitleaks_ran = False
    if gitleaks_bin:
        gitleaks_ran = True
        with tempfile.TemporaryDirectory(prefix="smard-gl-ignore-") as empty_ign_dir:
            default_cfg_path = Path(empty_ign_dir) / "default-gitleaks.toml"
            default_cfg_path.write_text("[extend]\nuseDefault = true\n", encoding="utf-8", newline="\n")
            gl_env = trusted_subproc_env(repo_root)
            gl_env.pop("GITLEAKS_CONFIG", None)
            gl_env.pop("GITLEAKS_CONFIG_TOML", None)
            if mode == "pre-commit":
                patch_bytes = _git(repo_root, ["diff", "--cached", "--full-index", "--no-ext-diff", "--no-textconv"]).stdout
            elif base_commit_ok:
                patch_bytes = _git(
                    repo_root,
                    ["log", "-p", "-m", "--full-diff", "--no-ext-diff", "--no-textconv", f"{resolved_base}..{target_sha}"],
                ).stdout
            else:
                patch_bytes = _git(
                    repo_root,
                    ["log", "-p", "-m", "--full-diff", "--no-ext-diff", "--no-textconv", target_sha],
                ).stdout

            gl_cmd = [
                gitleaks_bin,
                "stdin",
                "--config",
                str(default_cfg_path),
                "--redact",
                "--no-banner",
                "--ignore-gitleaks-allow",
                "--gitleaks-ignore-path",
                empty_ign_dir,
            ]
            payloads_to_scan: list[tuple[str, bytes]] = []
            if patch_bytes.strip():
                payloads_to_scan.append(("git-diff", patch_bytes))
            for rel, raw_blob in added_or_modified_blobs:
                if not raw_blob:
                    continue
                payloads_to_scan.append((rel, raw_blob))
                utf16_decoded = _try_decode_utf16_text(raw_blob)
                if utf16_decoded is not None:
                    payloads_to_scan.append((f"{rel} (utf-16)", utf16_decoded.encode("utf-8", errors="replace")))

            if mode in {"pre-push", "ci"}:
                use_sha256_oid = len(target_sha) == 64
                seen_blob_oids: set[str] = {
                    _git_blob_oid_of_bytes(raw_blob, sha256=use_sha256_oid)
                    for _, raw_blob in added_or_modified_blobs
                    if raw_blob
                }
                rev_spec = f"{resolved_base}..{target_sha}" if base_commit_ok else target_sha
                hist_proc = _git(
                    repo_root,
                    [
                        "log",
                        "-m",
                        "--root",
                        "--no-renames",
                        "--pretty=format:",
                        "--raw",
                        "--no-abbrev",
                        "--diff-filter=AM",
                        "-z",
                        rev_spec,
                    ],
                )
                pending_hist: list[tuple[str, str]] = []
                raw_tokens = hist_proc.stdout.split(b"\x00")
                tok_i = 0
                tok_n = len(raw_tokens)
                while tok_i < tok_n:
                    meta_b = raw_tokens[tok_i].lstrip(b"\r\n")
                    if not meta_b or not meta_b.startswith(b":") or tok_i + 1 >= tok_n:
                        tok_i += 1
                        continue
                    fields = meta_b[1:].decode("ascii", errors="replace").split()
                    hist_rel = raw_tokens[tok_i + 1].decode("utf-8", errors="surrogateescape")
                    tok_i += 2
                    if len(fields) < 5:
                        continue
                    dst_mode, dst_oid = fields[1], fields[3]
                    if (
                        dst_mode in {"120000", "160000"}
                        or not _HEX_OID_RE.fullmatch(dst_oid)
                        or _is_zero_oid(dst_oid)
                        or dst_oid in seen_blob_oids
                    ):
                        continue
                    seen_blob_oids.add(dst_oid)
                    pending_hist.append((dst_oid, hist_rel))

                if pending_hist:
                    chk = subprocess.run(
                        [
                            _git_bin(repo_root),
                            "-c",
                            "core.fsmonitor=false",
                            "cat-file",
                            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                        ],
                        cwd=str(repo_root),
                        env=trusted_subproc_env(repo_root),
                        input=("\n".join(oid for oid, _ in pending_hist) + "\n").encode("ascii"),
                        capture_output=True,
                    )
                    if chk.returncode != 0:
                        errors.append(
                            f"gitleaks pre-scan failed to inspect intermediate commit blobs (rc={chk.returncode})"
                        )
                    else:
                        allowed_oids: set[str] = set()
                        checked_oids: set[str] = set()
                        oid_to_rel = {oid: rel for oid, rel in pending_hist}
                        for chk_line in chk.stdout.decode("ascii", errors="replace").splitlines():
                            if not chk_line.strip():
                                continue
                            chk_parts = chk_line.split()
                            if len(chk_parts) == 3 and chk_parts[1] == "blob" and chk_parts[2].isdigit():
                                oid = chk_parts[0]
                                checked_oids.add(oid)
                                sz = int(chk_parts[2])
                                if sz > MAX_FILE_BYTES:
                                    rel = oid_to_rel.get(oid, oid[:12])
                                    errors.append(
                                        f"historical commit blob {oid[:12]} ({redact_personal_paths(rel)}) "
                                        f"exceeds max file size ({sz} > {MAX_FILE_BYTES} bytes) and cannot be secret-scanned"
                                    )
                                elif sz > 0:
                                    allowed_oids.add(oid)
                            else:
                                bad_oid = chk_parts[0] if chk_parts else "<unknown>"
                                rel = oid_to_rel.get(bad_oid, bad_oid[:12])
                                errors.append(
                                    f"gitleaks pre-scan failed: missing or unreadable historical blob {bad_oid[:12]} ({redact_personal_paths(rel)})"
                                )
                        unchecked_oids = [oid for oid, _ in pending_hist if oid not in checked_oids]
                        if unchecked_oids and not errors:
                            errors.append(
                                f"gitleaks pre-scan failed: {len(unchecked_oids)} historical blob(s) omitted by git cat-file --batch-check"
                            )
                        fetch_list = [(oid, rel) for oid, rel in pending_hist if oid in allowed_oids]
                        if fetch_list:
                            batch_p = subprocess.run(
                                [
                                    _git_bin(repo_root),
                                    "-c",
                                    "core.fsmonitor=false",
                                    "cat-file",
                                    "--batch",
                                ],
                                cwd=str(repo_root),
                                env=trusted_subproc_env(repo_root),
                                input=("\n".join(oid for oid, _ in fetch_list) + "\n").encode("ascii"),
                                capture_output=True,
                            )
                            if batch_p.returncode != 0:
                                errors.append(
                                    f"gitleaks pre-scan failed to read intermediate commit blobs (rc={batch_p.returncode})"
                                )
                            else:
                                raw_stream = batch_p.stdout
                                pos = 0
                                stream_len = len(raw_stream)
                                for dst_oid, hist_rel in fetch_list:
                                    nl = raw_stream.find(b"\n", pos)
                                    if nl == -1:
                                        errors.append(
                                            f"gitleaks pre-scan failed: truncated git cat-file --batch header at {dst_oid[:12]}"
                                        )
                                        break
                                    hdr = raw_stream[pos:nl].decode("ascii", errors="replace").split()
                                    pos = nl + 1
                                    if len(hdr) != 3 or hdr[0] != dst_oid or hdr[1] != "blob" or not hdr[2].isdigit():
                                        errors.append(
                                            f"gitleaks pre-scan failed: malformed git cat-file --batch record for {dst_oid[:12]}"
                                        )
                                        break
                                    blob_sz = int(hdr[2])
                                    if pos + blob_sz > stream_len:
                                        errors.append(
                                            f"gitleaks pre-scan failed: truncated git cat-file --batch body for {dst_oid[:12]}"
                                        )
                                        break
                                    hist_blob = raw_stream[pos : pos + blob_sz]
                                    if pos + blob_sz < stream_len and raw_stream[pos + blob_sz : pos + blob_sz + 1] == b"\n":
                                        pos += blob_sz + 1
                                    else:
                                        errors.append(
                                            f"gitleaks pre-scan failed: missing trailing newline in git cat-file --batch for {dst_oid[:12]}"
                                        )
                                        break
                                    if not hist_blob:
                                        continue
                                    hist_lbl = f"{hist_rel}@{dst_oid[:12]}"
                                    payloads_to_scan.append((hist_lbl, hist_blob))
                                    utf16_hist = _try_decode_utf16_text(hist_blob)
                                    if utf16_hist is not None:
                                        payloads_to_scan.append(
                                            (f"{hist_lbl} (utf-16)", utf16_hist.encode("utf-8", errors="replace"))
                                        )

            chunks: list[list[tuple[str, bytes]]] = []
            cur_chunk: list[tuple[str, bytes]] = []
            cur_chunk_bytes = 0
            chunk_limit = 4 * 1024 * 1024
            for item in payloads_to_scan:
                item_sz = len(item[1])
                if cur_chunk and cur_chunk_bytes + item_sz > chunk_limit:
                    chunks.append(cur_chunk)
                    cur_chunk = []
                    cur_chunk_bytes = 0
                cur_chunk.append(item)
                cur_chunk_bytes += item_sz + 2
            if cur_chunk:
                chunks.append(cur_chunk)

            gl_failed = False
            for chunk in chunks:
                if len(chunk) == 1:
                    chunk_bytes = chunk[0][1]
                else:
                    chunk_bytes = b"\n\n".join(b for _, b in chunk)
                gl_proc = subprocess.run(
                    gl_cmd,
                    cwd=empty_ign_dir,
                    env=gl_env,
                    input=chunk_bytes,
                    capture_output=True,
                )
                if gl_proc.returncode == 0:
                    continue
                if len(chunk) == 1:
                    out_txt = (gl_proc.stderr or gl_proc.stdout).decode("utf-8", errors="replace").strip()
                    detail = redact_personal_paths(out_txt)
                    errors.append(
                        f"gitleaks failed on {redact_personal_paths(chunk[0][0])} (rc={gl_proc.returncode}): {detail}"
                    )
                    gl_failed = True
                    break
                for lbl, scan_bytes in chunk:
                    ind_proc = subprocess.run(
                        gl_cmd,
                        cwd=empty_ign_dir,
                        env=gl_env,
                        input=scan_bytes,
                        capture_output=True,
                    )
                    if ind_proc.returncode != 0:
                        out_txt = (ind_proc.stderr or ind_proc.stdout).decode("utf-8", errors="replace").strip()
                        detail = redact_personal_paths(out_txt)
                        errors.append(
                            f"gitleaks failed on {redact_personal_paths(lbl)} (rc={ind_proc.returncode}): {detail}"
                        )
                        gl_failed = True
                        break
                if gl_failed:
                    break
    elif require_gitleaks or mode == "ci":
        errors.append("gitleaks executable not found in trusted PATH (required by fail-closed secret scan)")

    metrics = {
        "mode": mode,
        "branch": branch,
        "base_ref": resolved_base,
        "target_ref": target_sha,
        "changed_total": len(changed_entries),
        "reviewable_files": len(reviewable_files),
        "max_reviewable_files": active_cap_files,
        "reviewable_changed_lines": reviewable_changed_lines,
        "max_changed_lines": active_cap_lines,
        "transition_note": transition_note,
        "gitleaks_ran": gitleaks_ran,
    }
    return len(errors) == 0, errors, metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run deterministic SMard-Agent-Flow repository guardrails.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--mode", choices=("pre-commit", "pre-push", "ci"), default="pre-commit")
    parser.add_argument("--ci", action="store_true", help="Alias for --mode ci --require-gitleaks.")
    parser.add_argument("--base-ref", default="", help="Explicit base commit/branch for pre-push or CI.")
    parser.add_argument("--exact-base", action="store_true", help="Require --base-ref to be an ancestor of target (blocks rewinds).")
    parser.add_argument("--target-ref", default="HEAD", help="Explicit target commit for pre-push or CI.")
    parser.add_argument("--target-branch", default="", help="Explicit pushed branch name for pre-push.")
    parser.add_argument("--remote-name", default="", help="Destination remote name for pre-push identity verification.")
    parser.add_argument("--remote-url", default="", help="Destination remote URL for pre-push identity verification.")
    parser.add_argument("--require-gitleaks", action="store_true")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary.")
    args = parser.parse_args(argv)

    effective_mode = "ci" if args.ci else args.mode
    try:
        raw_rr = str(args.repo_root)
        if not raw_rr.strip():
            raise ValueError("--repo-root must not be empty or whitespace.")
        if os.name == "nt":
            norm_rr = raw_rr.replace("/", "\\")
            if norm_rr.startswith("\\\\") and not (
                norm_rr.startswith("\\\\?\\")
                and len(norm_rr) >= 7
                and norm_rr[4].isalpha()
                and norm_rr[5] == ":"
                and norm_rr[6] == "\\"
            ):
                raise ValueError("--repo-root rejects Windows UNC or device path.")
        ok, errors, metrics = run_guardrails(
            repo_root=Path(raw_rr).resolve(),
            mode=effective_mode,
            base_ref=args.base_ref,
            target_ref=args.target_ref,
            target_branch=args.target_branch,
            require_gitleaks=bool(args.require_gitleaks or args.ci),
            exact_base=bool(args.exact_base),
            remote_name=args.remote_name,
            remote_url=args.remote_url,
        )
    except (RuntimeError, ValueError, TypeError, OSError) as exc:
        msg = redact_personal_paths(str(exc))
        if args.json:
            _write_utf8_json_stdout({"ok": False, "metrics": {}, "errors": [msg]})
        else:
            _safe_print_line(f"[check_guardrails:{effective_mode}] BLOCKED — {msg}", stream=sys.stderr)
        return 1

    if args.json:
        _write_utf8_json_stdout({"ok": ok, "metrics": metrics, "errors": errors})
    else:
        status_lbl = "PASS" if ok else "BLOCKED"
        _safe_print_line(
            f"[check_guardrails:{effective_mode}] {status_lbl} | changed={metrics['changed_total']} | "
            f"reviewable_files={metrics['reviewable_files']}/{metrics['max_reviewable_files']} | "
            f"reviewable_lines={metrics['reviewable_changed_lines']}/{metrics['max_changed_lines']} | "
            f"gitleaks={metrics['gitleaks_ran']}"
        )
        for err in errors:
            _safe_print_line(f"  - {err}", stream=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
