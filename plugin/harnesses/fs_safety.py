#!/usr/bin/env python3
"""Cross-platform installer, updater, and verifier for smard-agent-flow across agent harnesses.

Supports Antigravity, Codex, Kimi Code, and Muse Code with zero external dependencies,
atomic file writes, symlink/junction rejection, deterministic placeholder resolution,
and SHA-256 verification of canonical skills and templates-v2 artifacts.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable


PLUGIN_NAME = 'smard-agent-flow'
ALL_HARNESSES: tuple[str, ...] = ('antigravity', 'codex', 'kimi', 'muse')
CANONICAL_SKILLS: tuple[str, ...] = (
    'architecture-decide',
    'audit',
    'contract-sign',
    'converge',
    'coordinate',
    'explore',
    'governance-constitute',
    'handoff-ledger',
    'implement',
    'intent-crystallize',
    'retrofit',
    'rewrite-clear',
    'specs-contract-sign',
    'specs-forge',
    'start-flow',
)
LEGACY_RENAMED_SKILLS: tuple[str, ...] = (
    'analyze',
    'clarify',
    'constitution',
    'dont-speak-alien',
    'handoff',
    'preflight',
    'smard-agent-flow',
    'specify',
    'tasks',
)
METHOD_COMPAT_ALIAS = 'method'
METHOD_ROUTER_SKILL = 'start-flow'
METHOD_CORE_DOCS: tuple[str, ...] = ('AGENTS.md', 'METHODOLOGY.md', 'RULES.md', 'INDEX.md')
TEMPLATES_V2_REL = Path('docs') / 'production-workflow' / 'templates-v2'
EXPECTED_TEMPLATES_V2_COUNT = 27

UNRESOLVED_PLACEHOLDERS: tuple[str, ...] = (
    '${CLAUDE_PLUGIN_ROOT}',
    '${user_config.method_repo}',
)
MUSE_SUPPORTED_MANIFEST_FIELDS: tuple[str, ...] = (
    'name',
    'displayName',
    'version',
    'description',
)
SYNCED_MANIFEST_FIELDS: tuple[str, ...] = (
    'name',
    'displayName',
    'version',
    'description',
    'author',
    'repository',
    'license',
    'keywords',
)

_SAFE_VERSION_RE = re.compile(r'^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$')
_FRONTMATTER_RE = re.compile(r'\A(---\r?\n)(.*?)(\r?\n---\r?\n?)', re.DOTALL)
_WIN_REPARSE_ATTR = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x0400)
_UTF8_BOM = b'\xef\xbb\xbf'


class SecurityError(ValueError):
    """Raised when a filesystem safety boundary (symlink, junction, UNC, traversal) is violated."""


class SourceBundleError(ValueError):
    """Raised when the canonical plugin source tree is missing required artifacts or malformed."""


@dataclass(frozen=True)
class SourceBundle:
    """Validated, read-only snapshot metadata for the canonical plugin source tree."""

    source_dir: Path
    manifest: dict[str, Any]
    version: str
    method_digests: dict[str, str]
    method_paths: dict[str, Path]
    templates_v2_digests: dict[str, str]
    skill_paths: dict[str, dict[str, Path]]
    agent_paths: dict[str, Path]
    codex_installer: Path | None


CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
WhichFunc = Callable[[str], str | None]


@dataclass(frozen=True)
class RuntimeDeps:
    """Injectable external tool discovery and command execution helpers."""

    which: WhichFunc = shutil.which
    run_cmd: CommandRunner = subprocess.run


@dataclass(frozen=True)
class HarnessPaths:
    """Resolved root paths and scope flags for all target harnesses."""

    antigravity_root: Path
    codex_home: Path
    kimi_home: Path
    muse_config_dir: Path
    claude_config_dir: Path | None
    codex_is_user_scope: bool
    muse_is_user_scope: bool


def default_source_dir() -> Path:
    """Return the canonical plugin/smard-agent-flow directory relative to plugin/harnesses/."""
    return Path(__file__).resolve().parent.parent / PLUGIN_NAME


def default_antigravity_root() -> Path:
    return Path.home() / '.gemini' / 'config' / 'plugins' / PLUGIN_NAME


def default_codex_home() -> Path:
    raw = os.environ.get('CODEX_HOME', '')
    if raw.strip():
        return Path(raw.strip())
    return Path.home() / '.codex'


def default_kimi_home() -> Path:
    return Path.home() / '.kimi-code'


def default_muse_config_dir() -> Path:
    return Path.home() / '.config' / 'muse'


def default_claude_config_dir() -> Path:
    raw = os.environ.get('CLAUDE_CONFIG_DIR', '')
    if raw.strip():
        return Path(raw.strip())
    return Path.home() / '.claude'


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        if os.name == 'nt' and getattr(exc, 'winerror', None) in {2, 3, 267}:
            return False
        return True


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if *path* is a symlink, Windows junction, or reparse point.

    Fails closed (returns True) on unexpected OSError so callers reject unreadable
    or ambiguous entries rather than traversing them.
    """
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        if os.name == 'nt' and getattr(exc, 'winerror', None) in {2, 3, 267}:
            return False
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == 'nt' and (getattr(st, 'st_file_attributes', 0) & _WIN_REPARSE_ATTR):
        return True
    is_junction = getattr(path, 'is_junction', None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) in {2, 3, 267}:
                return False
            return True
    return False


def _is_darwin_system_alias(cur: Path) -> bool:
    if sys.platform != 'darwin':
        return False
    if cur.parent != Path('/') or cur.name not in {'var', 'tmp', 'etc'}:
        return False
    try:
        target = os.readlink(cur)
    except OSError:
        return False
    return target in {f'private/{cur.name}', f'/private/{cur.name}'}


def _is_win_unc_or_device_path(raw: str) -> bool:
    if os.name != 'nt':
        return False
    norm = raw.lstrip().replace('/', '\\')
    if norm.startswith(('\\\\.\\', '\\??\\')):
        return True
    if norm.startswith('\\\\?\\'):
        body = norm[4:]
        if body.upper().startswith('UNC\\'):
            return True
        return not (len(body) >= 3 and body[0].isalpha() and body[1] == ':' and body[2] == '\\')
    return norm.startswith('\\\\')


def assert_safe_path(target: Path | str) -> Path:
    """Validate *target* and all existing ancestors contain no symlinks, junctions, or UNC hops."""
    raw = str(target)
    if not raw or not raw.strip() or '\x00' in raw:
        raise SecurityError('Path must not be empty or contain NUL bytes')
    if _is_win_unc_or_device_path(raw):
        raise SecurityError(f'UNC or device path rejected: {raw}')

    expanded = Path(raw).expanduser()
    if os.name == 'nt':
        raw_exp = str(expanded)
        if _is_win_unc_or_device_path(raw_exp):
            raise SecurityError(f'UNC or device path rejected: {raw_exp}')

    abs_path = Path(os.path.abspath(str(expanded)))
    if _is_win_unc_or_device_path(str(abs_path)):
        raise SecurityError(f'UNC or device path rejected after canonicalization: {abs_path}')
    parts = abs_path.parts
    if not parts:
        raise SecurityError(f'Invalid empty path: {raw}')

    cur = Path(parts[0])
    for seg in parts[1:]:
        cand = cur / seg
        if _is_darwin_system_alias(cand):
            cur = Path('/private') / cand.name
            continue
        if _lexists(cur):
            if is_reparse_or_symlink(cur):
                raise SecurityError(f'Symlink or junction ancestor rejected: {cur}')
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise SecurityError(f'Path ancestor is not a directory: {cur}')
        cur = cand
        if _lexists(cur) and is_reparse_or_symlink(cur):
            raise SecurityError(f'Symlink or junction rejected: {cur}')

    return cur


def _ensure_real_dir(directory: Path) -> Path:
    safe_dir = assert_safe_path(directory)
    parts = safe_dir.parts
    cur = Path(parts[0])
    for seg in parts[1:]:
        cur = cur / seg
        if _lexists(cur):
            if is_reparse_or_symlink(cur):
                raise SecurityError(f'Symlink or junction directory rejected: {cur}')
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise SecurityError(f'Expected directory, found non-directory: {cur}')
        else:
            cur.mkdir(exist_ok=False)
    return safe_dir


def _is_regular_file_nofollow(path: Path) -> bool:
    if not _lexists(path) or is_reparse_or_symlink(path):
        return False
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _is_real_dir_nofollow(path: Path) -> bool:
    if not _lexists(path) or is_reparse_or_symlink(path):
        return False
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def read_regular_bytes(path: Path) -> bytes:
    safe = assert_safe_path(path)
    if not _is_regular_file_nofollow(safe):
        raise SecurityError(f'Not a regular file (or symlink/junction): {safe}')
    with open(safe, 'rb') as fh:
        return fh.read()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(read_regular_bytes(path))


def atomic_write_bytes(dest: Path, data: bytes) -> bool:
    """Atomically write *data* to *dest*. Returns True if modified, False if already identical."""
    safe_dest = assert_safe_path(dest)
    _ensure_real_dir(safe_dest.parent)

    if _lexists(safe_dest):
        if is_reparse_or_symlink(safe_dest):
            raise SecurityError(f'Refusing to overwrite symlink or junction: {safe_dest}')
        if not stat.S_ISREG(os.lstat(safe_dest).st_mode):
            raise SecurityError(f'Refusing to overwrite non-regular file: {safe_dest}')
        if sha256_file(safe_dest) == sha256_bytes(data):
            return False

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='wb',
            dir=safe_dest.parent,
            prefix=f'.{safe_dest.name}.tmp.',
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if _lexists(safe_dest) and is_reparse_or_symlink(safe_dest):
            raise SecurityError(f'Symlink or junction appeared at destination: {safe_dest}')
        os.replace(tmp_path, safe_dest)
        tmp_path = None
        return True
    finally:
        if tmp_path is not None and _lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f'Non-standard JSON constant rejected: {token}')


def strict_json_loads(raw: str | bytes) -> Any:
    text = raw.decode('utf-8') if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, parse_constant=_reject_json_constant)


def atomic_write_json(dest: Path, payload: dict[str, Any]) -> bool:
    encoded = (json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + '\n').encode('utf-8')
    return atomic_write_bytes(dest, encoded)


def safe_remove_entry(path: Path, *, trusted_root: Path | None = None) -> None:
    """Delete a file or directory tree strictly without following symlinks/junctions."""
    raw = str(path)
    if not raw or not raw.strip() or '\x00' in raw:
        raise SecurityError('Removal target must not be empty or contain NUL bytes')
    raw_parts = Path(raw).parts
    if '..' in raw_parts:
        raise SecurityError(f'Parent traversal segment rejected in removal path: {raw}')
    if _is_win_unc_or_device_path(raw):
        raise SecurityError(f'UNC or device path rejected in removal path: {raw}')

    abs_raw = Path(os.path.abspath(str(Path(raw).expanduser())))
    if _is_win_unc_or_device_path(str(abs_raw)):
        raise SecurityError(f'UNC or device path rejected in removal path: {abs_raw}')
    if abs_raw.parent == abs_raw:
        raise SecurityError(f'Refusing to remove filesystem root: {abs_raw}')

    safe_parent = assert_safe_path(abs_raw.parent)
    abs_target = safe_parent / abs_raw.name
    if trusted_root is not None:
        safe_root = assert_safe_path(trusted_root)
        if abs_target == safe_root or not abs_target.is_relative_to(safe_root):
            raise SecurityError(f'Removal target {abs_target} escapes trusted root {safe_root}')

    if not _lexists(abs_target):
        return
    if is_reparse_or_symlink(abs_target):
        st_rep = os.lstat(abs_target)
        is_win_dir_reparse = os.name == 'nt' and (
            bool(getattr(st_rep, 'st_file_attributes', 0) & 0x10) or stat.S_ISDIR(st_rep.st_mode)
        )
        if is_win_dir_reparse:
            os.rmdir(abs_target)
        else:
            os.unlink(abs_target)
        return
    st = os.lstat(abs_target)
    if stat.S_ISDIR(st.st_mode):
        for child in list(abs_target.iterdir()):
            safe_remove_entry(child, trusted_root=trusted_root or abs_target)
        abs_target.rmdir()
    else:
        os.unlink(abs_target)


def walk_safe_files(root: Path) -> dict[str, Path]:
    """Walk *root* without following symlinks; reject any reparse point/symlink inside."""
    safe_root = assert_safe_path(root)
    if not _is_real_dir_nofollow(safe_root):
        raise SecurityError(f'Expected real directory: {safe_root}')
    found: dict[str, Path] = {}
    stack = [safe_root]
    while stack:
        current = stack.pop()
        for entry in sorted(current.iterdir(), key=lambda p: p.name):
            if is_reparse_or_symlink(entry):
                raise SecurityError(f'Symlink or junction rejected inside tree: {entry}')
            st = os.lstat(entry)
            if stat.S_ISDIR(st.st_mode):
                stack.append(entry)
            elif stat.S_ISREG(st.st_mode):
                rel = entry.relative_to(safe_root).as_posix()
                found[rel] = entry
            else:
                raise SecurityError(f'Unsupported non-regular filesystem entry: {entry}')
    return dict(sorted(found.items()))
