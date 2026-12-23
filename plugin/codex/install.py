#!/usr/bin/env python3
"""Package canonical skills for Codex; optionally register using its native CLI."""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import errno
import functools
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata

SOURCE = Path(__file__).resolve().parents[1] / 'smard-agent-flow'
NAME = 'smard-agent-flow'
MARKETPLACE = 'smard-agent-flow-local'
ADAPTER_VERSION = '3'
_WIN_REPARSE_ATTR = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x0400)
_SAFE_VERSION_RE = re.compile(r'^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$')
_FORBIDDEN_WIN_BATCH_EXTS = {'.bat', '.cmd'}
_WIN_DIRECT_EXE_EXTS = {'.exe', '.com'}
_FORBIDDEN_SHELL_INTERPRETER_STEMS = frozenset(
    {
        'cmd',
        'powershell',
        'pwsh',
        'cscript',
        'wscript',
        'mshta',
        'rundll32',
        'conhost',
        'forfiles',
        'pcalua',
        'sh',
        'bash',
        'dash',
        'zsh',
        'ksh',
        'csh',
        'tcsh',
        'fish',
        'wsl',
    }
)
_PACKAGED_SOURCE_SUBDIRS = ('skills', 'method', 'agents', 'assets', 'scripts', 'rules', 'commands')
_FORBIDDEN_SNAPSHOT_DIRS = frozenset({'__pycache__', 'node_modules', '.git', '.codex', '.svn', '.hg', '.venv', 'venv'})
_FORBIDDEN_CREDENTIAL_NAMES = frozenset(
    {
        '.git',
        '.codex',
        '.env',
        '.npmrc',
        '.pypirc',
        '.netrc',
        '.gitconfig',
        '.git-credentials',
        '.dockercfg',
        'auth.json',
        'credentials',
        'credentials.json',
        'secret.json',
        'secrets.json',
        'token.json',
        'tokens.json',
        'npmrc',
        'pypirc',
        'netrc',
        'kubeconfig',
        'pip.conf',
        'pip.ini',
    }
)
_FORBIDDEN_CREDENTIAL_PREFIXES = (
    '.env.',
    'auth.json.',
    'credentials.',
    'client_secret',
    'service_account',
    'service-account',
    'id_rsa',
    'id_ed25519',
    'id_ecdsa',
    'id_dsa',
)
_FORBIDDEN_CREDENTIAL_SUFFIXES = (
    '.bak',
    '.orig',
    '.old',
    '.save',
    '.tmp',
    '.temp',
    '.swp',
    '.swo',
    '~',
    '.pem',
    '.key',
    '.pfx',
    '.p12',
    '.jks',
    '.keystore',
    '.kdbx',
    '.crt',
    '.cer',
    '.der',
    '.ovpn',
    '.kubeconfig',
    '.pyc',
    '.pyo',
)
_ALLOWED_PACKAGED_EXACT_NAMES = frozenset({'.gitkeep', 'LICENSE'})
_ALLOWED_PACKAGED_EXTENSIONS = frozenset(
    {
        '.md',
        '.json',
        '.py',
        '.ps1',
        '.sh',
        '.js',
        '.mjs',
        '.cjs',
        '.html',
        '.css',
        '.png',
        '.svg',
        '.yml',
        '.yaml',
        '.cff',
        '.log',
    }
)
_KNOWN_MARKETPLACE_RECORD_KEYS = {
    'id',
    'name',
    'marketplace',
    'path',
    'source',
    'url',
    'enabled',
    'policy',
    'plugins',
    'category',
    'version',
    'description',
}
_ALLOWED_SUBPROCESS_ENV_KEYS = (
    'SYSTEMROOT',
    'WINDIR',
    'COMSPEC',
    'PATHEXT',
    'TEMP',
    'TMP',
    'TMPDIR',
    'USERPROFILE',
    'HOMEDRIVE',
    'HOMEPATH',
    'APPDATA',
    'LOCALAPPDATA',
    'PROGRAMDATA',
    'HOME',
    'XDG_CONFIG_HOME',
    'XDG_DATA_HOME',
    'XDG_CACHE_HOME',
    'XDG_STATE_HOME',
    'CODEX_HOME',
    'LANG',
    'LC_ALL',
    'LC_CTYPE',
    'TERM',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
)


_WIN_RESERVED_DOS_STEMS = frozenset(
    {
        'CON',
        'PRN',
        'AUX',
        'NUL',
        'CONIN$',
        'CONOUT$',
        *(f'COM{i}' for i in range(1, 10)),
        *(f'LPT{i}' for i in range(1, 10)),
        'COM\u00b9',
        'COM\u00b2',
        'COM\u00b3',
        'LPT\u00b9',
        'LPT\u00b2',
        'LPT\u00b3',
    }
)


def _can_safely_strip_win_verbatim(norm: str) -> bool:
    stripped_body = norm[4:]
    if (len(stripped_body.encode('utf-16-le', errors='surrogatepass')) // 2) >= 244:
        return False
    tail = norm[6:].lstrip('\\')
    if not tail:
        return True
    for seg in tail.split('\\'):
        if not seg:
            continue
        if seg in {'.', '..'} or seg[-1] in {' ', '.'}:
            return False
        stem = seg.split('.', 1)[0].rstrip(' .').upper()
        if stem in _WIN_RESERVED_DOS_STEMS:
            return False
    return True


def _strip_win_local_verbatim_str(raw: str) -> str:
    if os.name != 'nt':
        return raw
    norm = raw.lstrip().replace('/', '\\')
    if (
        norm.startswith('\\\\?\\')
        and len(norm) >= 7
        and norm[4].isalpha()
        and norm[5] == ':'
        and norm[6] == '\\'
        and not norm[4:].upper().startswith('UNC\\')
        and _can_safely_strip_win_verbatim(norm)
    ):
        return norm[4:]
    return raw


def _strip_win_local_verbatim_path(path: Path) -> Path:
    if os.name != 'nt':
        return path
    s = str(path)
    stripped = _strip_win_local_verbatim_str(s)
    return Path(stripped) if stripped != s else path


def _is_win_remote_drive_letter(drive_char: str) -> bool:
    if os.name != 'nt' or len(drive_char) != 1 or not drive_char.isalpha():
        return False
    try:
        return int(ctypes.windll.kernel32.GetDriveTypeW(f'{drive_char.upper()}:\\')) == 4
    except (AttributeError, OSError, ValueError):
        return False


def _is_win_unc_or_device_path(raw: str) -> bool:
    if os.name != 'nt':
        return False
    norm = raw.lstrip().replace('/', '\\')
    if norm.startswith('\\??\\'):
        if (
            len(norm) >= 7
            and norm[4].isalpha()
            and norm[5] == ':'
            and norm[6] == '\\'
            and not norm[4:].upper().startswith('UNC\\')
        ):
            return _is_win_remote_drive_letter(norm[4])
        return True
    if (
        norm.startswith('\\\\?\\')
        and len(norm) >= 7
        and norm[4].isalpha()
        and norm[5] == ':'
        and norm[6] == '\\'
        and not norm[4:].upper().startswith('UNC\\')
    ):
        return _is_win_remote_drive_letter(norm[4])
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ':' and _is_win_remote_drive_letter(norm[0]):
        return True
    return norm.startswith('\\\\\\\\'[:2])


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


def _is_reparse_or_symlink(path: Path) -> bool:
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
    is_junc = getattr(path, 'is_junction', None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) in {2, 3, 267}:
                return False
            return True
    return False


def _is_regular_file_nofollow(path: Path) -> bool:
    if not _lexists(path) or _is_reparse_or_symlink(path):
        return False
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _is_real_dir_nofollow(path: Path) -> bool:
    if not _lexists(path) or _is_reparse_or_symlink(path):
        return False
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _is_darwin_system_root_alias(cur: Path) -> bool:
    if sys.platform != 'darwin':
        return False
    if cur.parent != Path('/') or cur.name not in {'var', 'tmp', 'etc'}:
        return False
    try:
        target = os.readlink(cur)
    except OSError:
        return False
    return target in {f'private/{cur.name}', f'/private/{cur.name}'}


def _is_posix_world_writable(path: Path) -> bool:
    if os.name == 'nt':
        return False
    try:
        return bool(os.stat(path).st_mode & stat.S_IWOTH)
    except OSError:
        return True


def _is_posix_unprotected_writable_ancestor(dir_path: Path) -> bool:
    if os.name == 'nt':
        return False
    try:
        st = os.stat(dir_path)
    except OSError:
        return True
    if not (st.st_mode & stat.S_IWOTH):
        return False
    # Root-owned sticky system temp directories (e.g. /tmp, /private/tmp, /var/tmp with 0o1777 owned by uid 0)
    # prevent non-owners from unlinking or replacing subdirectories; non-sticky or non-root world-writable dirs do not.
    if bool(st.st_mode & getattr(stat, 'S_ISVTX', 0o1000)) and st.st_uid == 0:
        return False
    return True


def _assert_no_symlink_ancestors(target: Path | str) -> Path:
    if isinstance(target, str):
        if not target or not target.strip() or '\x00' in target:
            raise ValueError('Path must not be empty or contain NUL')
        raw_input = target
    elif isinstance(target, Path):
        raw_input = str(target)
        if not raw_input or '\x00' in raw_input:
            raise ValueError('Path must not be empty or contain NUL')
    else:
        raise TypeError(f'Expected Path or str, got {type(target).__name__}')

    if os.name == 'nt':
        if _is_win_unc_or_device_path(raw_input):
            raise ValueError('Windows UNC and device paths are rejected: ' + raw_input)
        norm_check = raw_input.lstrip().replace('/', '\\')
        if norm_check.startswith('\\\\?\\') and not _can_safely_strip_win_verbatim(norm_check):
            raise ValueError('Non-canonical Windows verbatim path (trailing space/dot or overlong) rejected: ' + raw_input)
        raw_input = _strip_win_local_verbatim_str(raw_input)
        tail_check = raw_input
        if len(tail_check) >= 2 and tail_check[0].isalpha() and tail_check[1] == ':':
            tail_check = tail_check[2:]
        if ':' in tail_check:
            raise ValueError('Embedded drive or stream designator rejected: ' + raw_input)

    seps = ('/', '\\') if os.name == 'nt' else ('/',)
    requires_trailing_dir = (
        raw_input.endswith(seps)
        or raw_input in {'.', '..'}
        or any(raw_input.endswith(sep + '.') or raw_input.endswith(sep + '..') for sep in seps)
    )

    target_path = Path(raw_input)
    rel_parts = target_path.parts[1:] if (target_path.drive or target_path.root) else target_path.parts
    for seg in rel_parts:
        if '\x00' in seg or '/' in seg:
            raise ValueError(f'Invalid path segment {seg!r} in {raw_input!r}')
        if os.name == 'nt':
            if '\\' in seg or ':' in seg:
                raise ValueError(f'Embedded drive, separator, or stream designator {seg!r} rejected in {raw_input!r}')
            if seg not in {'', '.', '..'}:
                if seg[-1] in {' ', '.'}:
                    raise ValueError(f'Trailing space or dot in Windows path segment {seg!r} rejected in {raw_input!r}')
                if seg.split('.', 1)[0].rstrip(' .').upper() in _WIN_RESERVED_DOS_STEMS:
                    raise ValueError(f'Reserved Windows DOS device name {seg!r} rejected in {raw_input!r}')

    if target_path.is_absolute():
        base = target_path
    elif os.name == 'nt' and target_path.drive:
        cwd_for_drive = os.path.abspath(target_path.drive)
        if _is_win_unc_or_device_path(cwd_for_drive):
            raise ValueError('Windows UNC and device paths are rejected: ' + cwd_for_drive)
        base = Path(cwd_for_drive).joinpath(*target_path.parts[1:])
    elif os.name == 'nt' and target_path.root:
        cwd_root = os.path.abspath('\\')
        if _is_win_unc_or_device_path(cwd_root):
            raise ValueError('Windows UNC and device paths are rejected: ' + cwd_root)
        base = Path(cwd_root).joinpath(*target_path.parts[1:])
    else:
        cwd_str = os.getcwd()
        if os.name == 'nt' and _is_win_unc_or_device_path(cwd_str):
            raise ValueError('Windows UNC working directory rejected: ' + cwd_str)
        base = Path(cwd_str).joinpath(*target_path.parts)

    if os.name == 'nt' and _is_win_unc_or_device_path(str(base)):
        raise ValueError('Windows UNC and device paths are rejected: ' + str(base))

    parts = base.parts
    if not parts:
        raise ValueError('Invalid empty path: ' + raw_input)
    cur_lex = Path(parts[0])
    for seg in parts[1:]:
        if '\x00' in seg or '/' in seg:
            raise ValueError(f'Invalid path segment {seg!r} in {raw_input!r}')
        if os.name == 'nt':
            if '\\' in seg or ':' in seg:
                raise ValueError(f'Embedded drive, separator, or stream designator {seg!r} rejected in {raw_input!r}')
            if seg not in {'', '.', '..'} and seg.split('.', 1)[0].rstrip(' .').upper() in _WIN_RESERVED_DOS_STEMS:
                raise ValueError(f'Reserved Windows DOS device name {seg!r} rejected in {raw_input!r}')
        if seg in {'', '.'}:
            if _lexists(cur_lex):
                if _is_reparse_or_symlink(cur_lex) and not _is_darwin_system_root_alias(cur_lex):
                    raise ValueError('Symlink or junction ancestor rejected: ' + str(cur_lex))
                if not stat.S_ISDIR(os.lstat(cur_lex).st_mode):
                    raise ValueError('Path traverses non-directory component: ' + str(cur_lex))
            continue
        if seg == '..':
            if not _lexists(cur_lex):
                raise ValueError('Path traverses missing component before "..": ' + str(cur_lex))
            if _is_reparse_or_symlink(cur_lex) and not _is_darwin_system_root_alias(cur_lex):
                raise ValueError('Symlink or junction traversed before "..": ' + str(cur_lex))
            if not stat.S_ISDIR(os.lstat(cur_lex).st_mode):
                raise ValueError('Path traverses non-directory component before "..": ' + str(cur_lex))
            cur_lex = cur_lex.parent
            continue
        if _lexists(cur_lex):
            if _is_reparse_or_symlink(cur_lex) and not _is_darwin_system_root_alias(cur_lex):
                raise ValueError('Symlink or junction ancestor rejected: ' + str(cur_lex))
            if not stat.S_ISDIR(os.lstat(cur_lex).st_mode):
                raise ValueError('Path ancestor is not a directory: ' + str(cur_lex))
        cand_next = cur_lex / seg
        if _is_darwin_system_root_alias(cand_next):
            cur_lex = Path('/private') / cand_next.name
            continue
        cur_lex = cand_next
        if _lexists(cur_lex) and _is_reparse_or_symlink(cur_lex):
            raise ValueError('Symlink or junction ancestor rejected: ' + str(cur_lex))

    raw_abs = _strip_win_local_verbatim_path(Path(os.path.abspath(str(cur_lex))))
    if (
        (_lexists(target_path) and _is_reparse_or_symlink(target_path) and not _is_darwin_system_root_alias(target_path))
        or (_lexists(raw_abs) and _is_reparse_or_symlink(raw_abs) and not _is_darwin_system_root_alias(raw_abs))
    ):
        raise ValueError('Symlink or junction rejected: ' + str(target_path))
    for cur in (raw_abs.parent, *raw_abs.parents):
        if cur.parent == cur:
            break
        if _is_darwin_system_root_alias(cur):
            continue
        if _lexists(cur):
            if _is_reparse_or_symlink(cur):
                raise ValueError('Symlink or junction ancestor rejected: ' + str(cur))
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise ValueError('Ancestor is not a directory: ' + str(cur))
    if requires_trailing_dir and _lexists(raw_abs):
        if _is_reparse_or_symlink(raw_abs) and not _is_darwin_system_root_alias(raw_abs):
            raise ValueError('Symlink or junction directory rejected: ' + str(raw_abs))
        if not _is_darwin_system_root_alias(raw_abs) and not stat.S_ISDIR(os.lstat(raw_abs).st_mode):
            raise ValueError('Trailing separator or dot component requires a directory: ' + str(target_path))
    return raw_abs


def _resolve_win_local_reparse_free(candidate: Path, *, max_hops: int = 32) -> Path | None:
    """Resolve Windows reparse/symlink hops in user space via `os.readlink`, returning `None` on any UNC/device hop."""
    s = str(candidate)
    if _is_win_unc_or_device_path(s):
        return None
    try:
        base = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    except OSError:
        return None
    if _is_win_unc_or_device_path(str(base)):
        return None
    raw_is_verbatim = s.lstrip().replace('/', '\\').startswith('\\\\?\\')
    raw_pre_parts = Path(_strip_win_local_verbatim_str(str(base))).parts
    if any((rp not in {'', '.', '..'} and rp[-1] in {' ', '.'}) for rp in raw_pre_parts[1:]):
        return None
    if not raw_is_verbatim:
        base = Path(os.path.abspath(str(base)))
        if _is_win_unc_or_device_path(str(base)):
            return None
    clean_base = _strip_win_local_verbatim_path(base)
    parts = clean_base.parts
    if not parts:
        return clean_base
    cur = Path(parts[0])
    if _is_win_unc_or_device_path(str(cur)):
        return None
    pending: list[str] = list(parts[1:])
    hops = 0
    while pending:
        seg = pending.pop(0)
        if seg in {'', '.'}:
            continue
        if seg == '..':
            cur = cur.parent
            continue
        if ':' in seg or '\\' in seg or '/' in seg or '\x00' in seg or seg[-1] in {' ', '.'}:
            return None
        nxt = cur / seg
        if _lexists(nxt) and _is_reparse_or_symlink(nxt):
            hops += 1
            if hops > max_hops:
                return None
            try:
                target = os.readlink(nxt)
            except OSError:
                return None
            if _is_win_unc_or_device_path(target):
                return None
            clean_t = _strip_win_local_verbatim_str(target)
            tp = Path(clean_t)
            tp_parts = tp.parts
            tp_tail = tp_parts[1:] if tp.is_absolute() else tp_parts
            if any((rp not in {'', '.', '..'} and rp[-1] in {' ', '.'}) for rp in tp_tail):
                return None
            rebuilt = _strip_win_local_verbatim_path(tp if tp.is_absolute() else (cur / tp))
            if _is_win_unc_or_device_path(str(rebuilt)):
                return None
            r_parts = rebuilt.parts
            if not r_parts or _is_win_unc_or_device_path(str(r_parts[0])):
                return None
            if any(
                (rp not in {'', '.', '..'} and (':' in rp or '\\' in rp or '/' in rp or '\x00' in rp or rp[-1] in {' ', '.'}))
                for rp in r_parts[1:]
            ):
                return None
            cur = Path(r_parts[0])
            pending = list(r_parts[1:]) + pending
            continue
        cur = nxt
    return cur


def _path_has_win_unc_reparse_target(candidate: Path) -> bool:
    if os.name != 'nt':
        return False
    safe_local = _resolve_win_local_reparse_free(candidate)
    if safe_local is None:
        return True
    try:
        resolved_win = str(safe_local.resolve(strict=False))
    except OSError:
        return False
    return _is_win_unc_or_device_path(resolved_win)


def _resolve_local_git_pointer_targets(anchor_dir: Path, raw_ptr: str) -> list[Path]:
    """Resolve a `.git` / `commondir` / `gitdir` / `core.worktree` pointer across local symlinks without probing UNC shares."""
    if (
        not raw_ptr
        or (os.name == 'nt' and not raw_ptr.strip())
        or '\x00' in raw_ptr
        or (os.name == 'nt' and ('\r' in raw_ptr or '\n' in raw_ptr))
        or _is_win_unc_or_device_path(raw_ptr)
    ):
        return []
    if _is_win_unc_or_device_path(str(anchor_dir)):
        return []
    if os.name != 'nt':
        try:
            os.fsencode(raw_ptr)
            os.fsencode(str(anchor_dir))
        except UnicodeEncodeError:
            return []
    cand = Path(_strip_win_local_verbatim_str(raw_ptr))
    combined = cand if cand.is_absolute() else (anchor_dir / cand)
    if _is_win_unc_or_device_path(str(combined)) or _path_has_win_unc_reparse_target(combined):
        return []
    posix_unfollowed: Path | None = None
    if os.name != 'nt' and combined.parts:
        try:
            cur_p = Path(combined.parts[0])
            for seg_p in combined.parts[1:]:
                if seg_p in {'', '.'}:
                    if not cur_p.is_dir():
                        return []
                    continue
                if seg_p == '..':
                    if not cur_p.is_dir():
                        return []
                    cur_p = Path(os.path.realpath(cur_p)).parent
                    continue
                if _lexists(cur_p) and not cur_p.is_dir():
                    return []
                cur_p = cur_p / seg_p
            posix_unfollowed = cur_p
        except (OSError, UnicodeEncodeError):
            return []
    try:
        lex_abs = (
            posix_unfollowed
            if posix_unfollowed is not None
            else _strip_win_local_verbatim_path(Path(os.path.abspath(_strip_win_local_verbatim_str(str(combined)))))
        )
        if _is_win_unc_or_device_path(str(lex_abs)) or _path_has_win_unc_reparse_target(lex_abs):
            return []
        resolved_str = _fast_resolve_str(str(combined))
    except (OSError, UnicodeEncodeError):
        return []
    if _is_win_unc_or_device_path(resolved_str):
        return []
    res_path = _strip_win_local_verbatim_path(Path(resolved_str))
    if _path_has_win_unc_reparse_target(res_path):
        return []
    targets: list[Path] = [lex_abs]
    if str(res_path) != str(lex_abs):
        targets.append(res_path)
    return targets


def _safe_local_git_pointer(anchor_dir: Path, raw_ptr: str) -> Path | None:
    targets = _resolve_local_git_pointer_targets(anchor_dir, raw_ptr)
    return targets[-1] if targets else None


def _decode_git_metadata_line(raw_bytes: bytes, *, strip_gitdir_prefix: bool = False) -> str | None:
    if b'\x00' in raw_bytes:
        return None
    line = raw_bytes.rstrip(b'\r\n')
    if os.name == 'nt' and (b'\r' in line or b'\n' in line):
        return None
    if strip_gitdir_prefix:
        if not line.startswith(b'gitdir: '):
            return None
        line = line[8:]
    if not line or (os.name == 'nt' and not line.strip()):
        return None
    try:
        return os.fsdecode(line)
    except UnicodeDecodeError:
        return None


def _unescape_git_config_value(raw_val: str) -> str | None:
    s = raw_val
    out: list[tuple[str, bool]] = []
    in_quotes = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"':
            in_quotes = not in_quotes
            out.append(('', True))
            i += 1
            continue
        if not in_quotes and ch in {'#', ';'}:
            break
        if ch == '\\':
            if i + 1 >= n:
                return None
            nxt = s[i + 1]
            if nxt == 'n':
                out.append(('\n', True))
            elif nxt == 't':
                out.append(('\t', True))
            elif nxt == 'b':
                out.append(('\b', True))
            elif nxt in {'\\', '"'}:
                out.append((nxt, True))
            else:
                return None
            i += 2
            continue
        out.append((ch, in_quotes))
        i += 1
    if in_quotes:
        return None
    start = 0
    end = len(out)
    while start < end and not out[start][1] and out[start][0] in {' ', '\t'}:
        start += 1
    while end > start and not out[end - 1][1] and out[end - 1][0] in {' ', '\t'}:
        end -= 1
    return ''.join(ch for ch, _ in out[start:end])


def _read_git_metadata_file_local(meta_path: Path, max_bytes: int = 262144) -> bytes | None:
    if _is_win_unc_or_device_path(str(meta_path)) or _path_has_win_unc_reparse_target(meta_path):
        return None
    try:
        st_follow = os.stat(meta_path)
    except OSError:
        return None
    if not stat.S_ISREG(st_follow.st_mode):
        return None
    resolved_str = _fast_resolve_str(str(meta_path))
    if _is_win_unc_or_device_path(resolved_str):
        return None
    phys = _strip_win_local_verbatim_path(Path(resolved_str))
    if not _is_regular_file_nofollow(phys):
        return None
    if st_follow.st_ino and _inode_id_nofollow(phys) != (st_follow.st_dev, st_follow.st_ino):
        return None
    try:
        return _read_regular_file_nofollow(phys, max_bytes=max_bytes)
    except (OSError, ValueError):
        return None


def _split_git_config_logical_lines(raw_text: str) -> list[str]:
    logical: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for raw_seg in raw_text.split('\n'):
        phys_ln = raw_seg[:-1] if raw_seg.endswith('\r') else raw_seg
        i = 0
        n = len(phys_ln)
        continued = False
        while i < n:
            ch = phys_ln[i]
            if not in_quotes and ch in {'#', ';'}:
                break
            if ch == '\\':
                if i + 1 < n:
                    buf.append(ch)
                    buf.append(phys_ln[i + 1])
                    i += 2
                    continue
                continued = True
                i += 1
                continue
            if ch == '"':
                in_quotes = not in_quotes
            buf.append(ch)
            i += 1
        if not continued:
            logical.append(''.join(buf))
            buf = []
            in_quotes = False
    if buf:
        logical.append(''.join(buf))
    return logical


def _parse_git_bool(raw: str) -> bool | None:
    v = raw.lower()
    if v in {'true', 'yes', 'on'}:
        return True
    if v in {'false', 'no', 'off', ''}:
        return False
    num_s = v.lstrip(' \t\n\r\v\f')
    if not num_s:
        return None
    scale = 1
    if num_s[-1] in {'k', 'm', 'g'}:
        scale = {'k': 1024, 'm': 1024 * 1024, 'g': 1024 * 1024 * 1024}[num_s[-1]]
        num_s = num_s[:-1]
    sign = ''
    body = num_s
    if body.startswith(('+', '-')):
        sign, body = body[0], body[1:]
    if not body:
        return None
    if body.startswith('0x'):
        if not re.fullmatch(r'0x[0-9a-f]+', body):
            return None
        base = 16
    elif body.startswith('0') and len(body) > 1:
        if not re.fullmatch(r'0[0-7]+', body):
            return None
        base = 8
    else:
        if not re.fullmatch(r'[0-9]+', body):
            return None
        base = 10
    try:
        scaled = int(sign + body, base) * scale
    except ValueError:
        return None
    # Git's `git_parse_maybe_bool` delegates numeric parsing to `git_parse_int` (32-bit signed int range).
    if not (-(1 << 31) <= scaled <= (1 << 31) - 1):
        return None
    return scaled != 0


def _parse_git_config_core_and_format(
    git_dir: Path,
    *,
    strict: bool = False,
    cfg_filename: str = 'config',
) -> tuple[list[str], bool, bool]:
    if _is_win_unc_or_device_path(str(git_dir)) or _path_has_win_unc_reparse_target(git_dir):
        if strict:
            raise ValueError(f'Unsafe or nonlocal Git directory: {git_dir}')
        return [], False, False
    cfg_path = git_dir / cfg_filename
    if _is_win_unc_or_device_path(str(cfg_path)) or _path_has_win_unc_reparse_target(cfg_path):
        if strict:
            raise ValueError(f'Unsafe or nonlocal Git config file: {cfg_path}')
        return [], False, False
    if not _lexists(cfg_path):
        return [], False, False
    raw_bytes = _read_git_metadata_file_local(cfg_path, max_bytes=16 * 1024 * 1024)
    if raw_bytes is None:
        if strict:
            raise ValueError(f'Unsafe, oversized, or unreadable Git config file: {cfg_path}')
        return [], False, False
    if raw_bytes.startswith(b'\xef\xbb\xbf'):
        raw_bytes = raw_bytes[3:]
    try:
        if os.name != 'nt':
            raw_text = os.fsdecode(raw_bytes)
        else:
            raw_text = raw_bytes.decode('utf-8', errors='strict' if strict else 'surrogateescape')
    except UnicodeDecodeError as exc:
        raise ValueError(f'Invalid encoding in Git config file: {cfg_path}') from exc
    logical_lines = _split_git_config_logical_lines(raw_text)

    section_name = ''
    section_sub: str | None = None
    raw_worktrees: list[str] = []
    is_sha256 = False
    has_worktree_cfg = False
    sec_re = re.compile(r'^\s*\[\s*([A-Za-z0-9-]+)(?:\.([A-Za-z0-9._-]+)|\s+"((?:\\.|[^"\\])*)")?\s*\](.*)$')
    for ln in logical_lines:
        stripped = ln.strip()
        if not stripped or stripped[0] in {'#', ';'}:
            continue
        m_sec = sec_re.match(ln)
        if m_sec:
            section_name = m_sec.group(1).lower()
            section_sub = m_sec.group(2) if m_sec.group(2) is not None else m_sec.group(3)
            ln = m_sec.group(4)
            if not ln or not ln.strip() or ln.lstrip()[0] in {'#', ';'}:
                continue
        elif stripped.startswith('['):
            section_name = ''
            section_sub = None
            continue
        if '=' not in ln:
            raw_bare = ln.strip()
            if strict and not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]*', raw_bare):
                raise ValueError(f'Malformed valueless line or missing "=" in Git config file: {cfg_path}')
            bare_key = raw_bare.lower()
            if section_name == 'extensions' and section_sub is None and bare_key == 'worktreeconfig':
                has_worktree_cfg = True
            elif strict and section_sub is None and (
                (section_name == 'core' and bare_key == 'worktree')
                or (section_name == 'extensions' and bare_key == 'objectformat')
            ):
                raise ValueError(f'Valueless {section_name}.{bare_key} setting in Git config file: {cfg_path}')
            continue
        key, raw_val = ln.split('=', 1)
        raw_key_trimmed = key.strip()
        if strict and not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]*', raw_key_trimmed):
            raise ValueError(f'Malformed key name in Git config file: {cfg_path}')
        k_low = raw_key_trimmed.lower()
        if section_name == 'core' and section_sub is None and k_low == 'worktree':
            wt_val = _unescape_git_config_value(raw_val)
            if wt_val is None:
                if strict:
                    raise ValueError(f'Malformed escape or unclosed quote in core.worktree in Git config file: {cfg_path}')
                continue
            if os.name == 'nt' and any(0xD800 <= ord(ch) <= 0xDFFF for ch in wt_val):
                if strict:
                    raise ValueError(f'Invalid UTF-8 core.worktree path in Git config file: {cfg_path}')
                continue
            if wt_val:
                raw_worktrees.append(wt_val)
        elif section_name == 'extensions' and section_sub is None and k_low == 'objectformat':
            of_val = _unescape_git_config_value(raw_val)
            if of_val is None:
                if strict:
                    raise ValueError(
                        f'Malformed escape or unclosed quote in extensions.objectFormat in Git config file: {cfg_path}'
                    )
                continue
            if strict:
                if of_val not in {'sha1', 'sha256'}:
                    raise ValueError(f'Unsupported extensions.objectFormat in Git config file: {cfg_path}')
                is_sha256 = of_val == 'sha256'
            else:
                if of_val in {'sha1', 'sha256'}:
                    is_sha256 = of_val == 'sha256'
        elif section_name == 'extensions' and section_sub is None and k_low == 'worktreeconfig':
            wc_val = _unescape_git_config_value(raw_val)
            if wc_val is None:
                if strict:
                    raise ValueError(
                        f'Malformed escape or unclosed quote in extensions.worktreeConfig in Git config file: {cfg_path}'
                    )
                continue
            parsed_b = _parse_git_bool(wc_val)
            if parsed_b is None:
                if strict:
                    raise ValueError(f'Invalid boolean extensions.worktreeConfig in Git config file: {cfg_path}')
                continue
            has_worktree_cfg = parsed_b
    return raw_worktrees, is_sha256, has_worktree_cfg


def _extract_git_config_core_worktrees_with_flag(
    git_dir: Path,
    *,
    force_worktree_cfg: bool = False,
) -> tuple[list[Path], bool]:
    raw_worktrees, _, has_wt_cfg = _parse_git_config_core_and_format(git_dir, strict=False)
    if has_wt_cfg or force_worktree_cfg:
        extra_wts, _, _ = _parse_git_config_core_and_format(git_dir, strict=False, cfg_filename='config.worktree')
        raw_worktrees.extend(extra_wts)
    worktrees: list[Path] = []
    for wt_val in raw_worktrees:
        worktrees.extend(_resolve_local_git_pointer_targets(git_dir, wt_val))
    return worktrees, has_wt_cfg


def _extract_git_config_core_worktrees(git_dir: Path) -> list[Path]:
    worktrees, _ = _extract_git_config_core_worktrees_with_flag(git_dir)
    return worktrees


def _resolve_commondir_for_git_dir(
    git_dir_phys: Path,
    discovered: list[Path],
    *,
    strict: bool,
) -> Path | None:
    if _is_win_unc_or_device_path(str(git_dir_phys)) or _path_has_win_unc_reparse_target(git_dir_phys):
        if strict:
            raise ValueError(f'Unsafe or nonlocal Git directory: {git_dir_phys}')
        return None
    cd_path = git_dir_phys / 'commondir'
    if _is_win_unc_or_device_path(str(cd_path)) or _path_has_win_unc_reparse_target(cd_path):
        if strict:
            raise ValueError(f'Unsafe or nonlocal Git commondir metadata: {cd_path}')
        return None
    if not _lexists(cd_path):
        return git_dir_phys
    raw_cd_bytes = _read_git_metadata_file_local(cd_path)
    if raw_cd_bytes is None:
        if strict:
            raise ValueError(f'Unsafe or non-regular Git commondir metadata: {cd_path}')
        return None
    raw_cd = _decode_git_metadata_line(raw_cd_bytes, strip_gitdir_prefix=False)
    if raw_cd is None:
        if strict:
            raise ValueError(f'Malformed Git commondir metadata: {cd_path}')
        return None
    cd_targets = _resolve_local_git_pointer_targets(git_dir_phys, raw_cd)
    if not cd_targets or not _is_real_dir_nofollow(cd_targets[-1]):
        if strict:
            raise ValueError(f'Invalid or non-directory Git commondir target in {cd_path}')
        return None
    discovered.extend(cd_targets)
    return cd_targets[-1]


def _inspect_dot_git_details(checkout_dir: Path, *, strict: bool = False) -> tuple[list[Path], Path | None, Path | None]:
    """Return `(all_discovered_git_dirs, active_git_dir, physical_common_dir)` for `checkout_dir / '.git'`."""
    if _is_win_unc_or_device_path(str(checkout_dir)) or _path_has_win_unc_reparse_target(checkout_dir):
        if strict:
            raise ValueError(f'Unsafe or nonlocal checkout path: {checkout_dir}')
        return [], None, None
    dot_git = checkout_dir / '.git'
    if _is_win_unc_or_device_path(str(dot_git)) or _path_has_win_unc_reparse_target(dot_git):
        if strict:
            raise ValueError(f'Unsafe or nonlocal .git marker: {dot_git}')
        return [], None, None
    if not _lexists(dot_git):
        return [], None, None
    discovered: list[Path] = []
    dg_targets = _resolve_local_git_pointer_targets(checkout_dir, '.git')
    if not dg_targets:
        if strict:
            raise ValueError(f'Unsafe or nonlocal .git marker: {dot_git}')
        return [], None, None
    try:
        st_dot_follow = os.stat(dot_git)
    except OSError as exc:
        if strict:
            raise ValueError(f'Broken or inaccessible .git marker {dot_git}: {exc}') from exc
        return dg_targets, None, None
    dg_phys = dg_targets[-1]
    try:
        st_phys = os.lstat(dg_phys)
    except OSError as exc:
        if strict:
            raise ValueError(f'Unable to stat .git target {dg_phys}: {exc}') from exc
        return dg_targets, None, None
    if st_dot_follow.st_ino and st_phys.st_ino and (st_dot_follow.st_dev, st_dot_follow.st_ino) != (st_phys.st_dev, st_phys.st_ino):
        if strict:
            raise ValueError(f'Inconsistent .git marker resolution for {dot_git}')
        return dg_targets, None, None
    if stat.S_ISDIR(st_phys.st_mode) and not _is_reparse_or_symlink(dg_phys):
        discovered.extend(dg_targets)
        common_dir = _resolve_commondir_for_git_dir(dg_phys, discovered, strict=strict)
        if common_dir is None:
            return discovered, None, None
        return discovered, dg_phys, common_dir
    if stat.S_ISREG(st_phys.st_mode) and not _is_reparse_or_symlink(dg_phys):
        raw_dg_bytes = _read_git_metadata_file_local(dg_phys, max_bytes=65536)
        if raw_dg_bytes is None:
            if strict:
                raise ValueError(f'Unreadable .git pointer file: {dg_phys}')
            return discovered, None, None
        raw_gd = _decode_git_metadata_line(raw_dg_bytes, strip_gitdir_prefix=True)
        if raw_gd is None:
            if strict:
                raise ValueError(f'Malformed gitdir pointer file: {dg_phys}')
            return discovered, None, None
        gd_targets = _resolve_local_git_pointer_targets(checkout_dir, raw_gd)
        if not gd_targets:
            if strict:
                raise ValueError(f'Unsafe or nonlocal gitdir pointer target in {dg_phys}')
            return discovered, None, None
        discovered.extend(gd_targets)
        gd_phys = gd_targets[-1] if _is_real_dir_nofollow(gd_targets[-1]) else None
        if gd_phys is None:
            if strict:
                raise ValueError(f'Resolved gitdir pointer target is not a regular directory: {dg_phys}')
            return discovered, None, None
        common_dir = _resolve_commondir_for_git_dir(gd_phys, discovered, strict=strict)
        if common_dir is None:
            return discovered, None, None
        return discovered, gd_phys, common_dir
    if strict:
        raise ValueError(f'Unsupported .git marker type: {dot_git}')
    return discovered, None, None


def _inspect_dot_git_marker(checkout_dir: Path) -> tuple[list[Path], Path | None]:
    """Return `(all_discovered_git_dirs, physical_common_dir)` for `checkout_dir / '.git'`."""
    discovered, _, common_dir = _inspect_dot_git_details(checkout_dir, strict=False)
    return discovered, common_dir


def _read_regular_file_nofollow(path: Path, *, max_bytes: int | None = None) -> bytes:
    _assert_no_symlink_ancestors(path)
    flags = (
        os.O_RDONLY
        | getattr(os, 'O_BINARY', 0)
        | getattr(os, 'O_NOFOLLOW', 0)
        | getattr(os, 'O_NONBLOCK', 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f'Unable to open regular non-symlink file {path}: {exc}') from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'Non-regular file rejected (FIFO/device/socket): {path}')
        if os.name == 'nt' and (getattr(st, 'st_file_attributes', 0) & _WIN_REPARSE_ATTR):
            raise ValueError(f'Reparse-point file rejected: {path}')
        if max_bytes is not None and st.st_size > max_bytes:
            raise ValueError(f'File exceeds {max_bytes}-byte limit: {path}')
        if getattr(os, 'O_NONBLOCK', 0) and os.name != 'nt':
            import fcntl

            cur_fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, cur_fl & ~os.O_NONBLOCK)
        chunks = []
        total = 0
        while True:
            read_sz = 65536 if max_bytes is None else min(65536, max_bytes - total + 1)
            blk = os.read(fd, max(1, read_sz))
            if not blk:
                break
            total += len(blk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f'File exceeds {max_bytes}-byte limit: {path}')
            chunks.append(blk)
        return b''.join(chunks)
    finally:
        os.close(fd)


def _iter_tree_files_nofollow(root: Path, *, skip_bytecode: bool = False) -> list[Path]:
    """Enumerate files under `root` via `os.scandir(..., follow_symlinks=False)` in canonical sorted Path order."""
    _assert_no_symlink_ancestors(root)
    if not _is_real_dir_nofollow(root):
        raise ValueError('Tree root is not a regular directory: ' + str(root))

    files_out: list[Path] = []
    stack: list[Path] = [root]
    while stack:
        cur_dir = stack.pop()
        if _is_reparse_or_symlink(cur_dir):
            raise ValueError('Symlink directory in tree: ' + str(cur_dir))
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        subdirs: list[Path] = []
        for entry in entries:
            ep = Path(entry.path)
            if entry.is_symlink() or _is_reparse_or_symlink(ep):
                raise ValueError('Symlink or junction in tree: ' + str(ep))
            if entry.is_dir(follow_symlinks=False):
                if skip_bytecode and entry.name == '__pycache__':
                    continue
                subdirs.append(ep)
            else:
                if skip_bytecode and entry.name.endswith('.pyc'):
                    continue
                files_out.append(ep)
        for sd in reversed(subdirs):
            stack.append(sd)
    return sorted(files_out)


def _assert_no_symlinks_in_tree(root: Path) -> None:
    _iter_tree_files_nofollow(root, skip_bytecode=False)


def _fast_resolve_abs_cached(uncollapsed_abs: str) -> str:
    p = Path(uncollapsed_abs)
    if os.name == 'nt':
        if p.drive and not os.path.exists(p.drive + '\\'):
            return str(_strip_win_local_verbatim_path(Path(os.path.abspath(uncollapsed_abs))))
        safe_local = _resolve_win_local_reparse_free(p)
        if safe_local is None:
            return str(_strip_win_local_verbatim_path(Path(os.path.abspath(uncollapsed_abs))))
        try:
            resolved_win = str(safe_local.resolve(strict=False))
            if _is_win_unc_or_device_path(resolved_win):
                return str(safe_local)
            return str(_strip_win_local_verbatim_path(Path(resolved_win)))
        except OSError:
            return str(safe_local)
    parts = p.parts
    if not parts:
        return str(_strip_win_local_verbatim_path(p))
    cur = Path('/') if parts[0].startswith('/') else Path(parts[0])
    pending: list[str] = list(parts[1:])
    hops = 0
    while pending:
        seg = pending.pop(0)
        if seg in {'', '.'}:
            if _lexists(cur) and not _is_reparse_or_symlink(cur) and not cur.is_dir():
                return str(cur.joinpath('.', *pending)) if pending else str(cur)
            continue
        if seg == '..':
            if not _lexists(cur) or _is_reparse_or_symlink(cur) or not cur.is_dir():
                return str(cur.joinpath('..', *pending))
            cur = cur.parent
            continue
        nxt = cur / seg
        if _lexists(nxt) and _is_reparse_or_symlink(nxt):
            hops += 1
            if hops > 40:
                return str(nxt.joinpath(*pending))
            try:
                raw_link = os.readlink(nxt)
            except OSError:
                return str(nxt.joinpath(*pending))
            if not raw_link or '\x00' in raw_link:
                return str(nxt.joinpath(*pending))
            tp = Path(raw_link)
            if tp.is_absolute():
                cur = Path('/')
                pending = [*tp.parts[1:], *pending]
            else:
                pending = [*tp.parts, *pending]
            continue
        cur = nxt
    return str(cur)


def _fast_resolve_str(raw: str) -> str:
    if _is_win_unc_or_device_path(raw):
        return os.path.abspath(raw)
    clean_raw = _strip_win_local_verbatim_str(raw)
    p = Path(clean_raw)
    if p.is_absolute():
        uncollapsed_abs = str(p)
    elif os.name == 'nt' and p.drive:
        uncollapsed_abs = str(Path(os.path.abspath(p.drive)).joinpath(*p.parts[1:]))
    elif os.name == 'nt' and p.root:
        uncollapsed_abs = str(Path(os.path.abspath('\\')).joinpath(*p.parts[1:]))
    else:
        uncollapsed_abs = str(Path.cwd() / p)
    return _fast_resolve_abs_cached(_strip_win_local_verbatim_str(uncollapsed_abs))


def _norm_key(path: Path) -> str:
    clean = _strip_win_local_verbatim_path(path)
    return str(clean).lower() if os.name == 'nt' else str(clean)


def _inode_id_nofollow(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not st.st_ino:
        return None
    return (st.st_dev, st.st_ino)


def _fs_dedup_key(path: Path) -> tuple:
    clean = _strip_win_local_verbatim_path(path)
    s = str(clean)
    if not _is_win_unc_or_device_path(s):
        ino = _inode_id_nofollow(clean)
        if ino is not None:
            return ('ino', ino[0], ino[1])
        return ('path', s)
    return ('unc', s.lower() if os.name == 'nt' else s)


def _ascii_swapcase(s: str) -> str:
    return ''.join(
        ch.lower() if 'A' <= ch <= 'Z' else (ch.upper() if 'a' <= ch <= 'z' else ch)
        for ch in s
    )


def _query_win_dir_case_insensitive(dir_path: Path) -> bool | None:
    if os.name != 'nt':
        return None
    from ctypes import wintypes

    s = str(dir_path)
    if _is_win_unc_or_device_path(s):
        return True
    clean_p = _strip_win_local_verbatim_path(Path(os.path.abspath(str(_strip_win_local_verbatim_path(dir_path)))))
    verbatim_str = str(clean_p) if str(clean_p).startswith('\\\\?\\') else ('\\\\?\\' + str(clean_p))
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll')
    create_file = k32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    close_handle = k32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    invalid_handle = wintypes.HANDLE(-1).value
    # FILE_READ_ATTRIBUTES=0x80, FILE_SHARE_READ|WRITE|DELETE=7, OPEN_EXISTING=3, BACKUP_SEMANTICS|OPEN_REPARSE_POINT=0x02200000
    h = create_file(verbatim_str, 0x80, 7, None, 3, 0x02200000, None)
    if h == invalid_handle or h is None:
        return None
    try:
        iosb = (ctypes.c_void_p * 2)()
        cs_flags = wintypes.ULONG(0)
        # FileCaseSensitiveInformation = 71; FILE_CS_FLAG_CASE_SENSITIVE_DIR = 0x1
        status = int(ntdll.NtQueryInformationFile(h, ctypes.byref(iosb), ctypes.byref(cs_flags), 4, 71)) & 0xFFFFFFFF
        if status == 0:
            return (cs_flags.value & 1) == 0
        return None
    finally:
        close_handle(h)


def _is_linux_fs_inherently_case_insensitive(target_dir: Path) -> bool | None:
    if not sys.platform.startswith('linux'):
        return None
    if hasattr(os, 'getxattr'):
        with contextlib.suppress(OSError):
            wsl_cs = os.getxattr(str(target_dir), 'system.wsl_case_sensitive').rstrip(b'\x00').strip()
            if wsl_cs == b'1':
                return False
            if wsl_cs == b'0':
                return True
    fat_ci_fstypes = {'vfat', 'msdos', 'umsdos', 'fat', 'exfat'}
    try:
        st_dir = os.lstat(target_dir)
        dev_tag = f'{os.major(st_dir.st_dev)}:{os.minor(st_dir.st_dev)}'
        mountinfo = Path('/proc/self/mountinfo').read_text(encoding='utf-8', errors='replace')
        matched_fstype: str | None = None
        matched_super_opts: str = ''
        for ln in mountinfo.splitlines():
            if ' - ' not in ln:
                continue
            left, right = ln.split(' - ', 1)
            lparts = left.split()
            rparts = right.split()
            if len(lparts) >= 5 and rparts and lparts[2] == dev_tag:
                matched_fstype = rparts[0].lower()
                matched_super_opts = rparts[2] if len(rparts) >= 3 else ''
        if matched_fstype is not None:
            opts = {
                tok.strip().lower()
                for part in matched_super_opts.split(',')
                for tok in part.split(';')
                if tok.strip()
            }
            if matched_fstype in fat_ci_fstypes:
                if 'check=s' in opts or 'check=strict' in opts:
                    return False
                return True
            if matched_fstype == 'drvfs' or (matched_fstype == '9p' and 'aname=drvfs' in opts):
                if 'case=force' in opts:
                    return False
                return True
            return None
    except OSError:
        pass
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        statfs_fn = getattr(libc, 'statfs', None)
        if statfs_fn is not None:
            buf = (ctypes.c_ulong * 32)()
            statfs_fn.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
            statfs_fn.restype = ctypes.c_int
            if statfs_fn(os.fsencode(target_dir), ctypes.byref(buf)) == 0:
                f_type = int(buf[0]) & 0xFFFFFFFF
                if f_type == 0x2011BAB0:  # EXFAT_SUPER_MAGIC (no case-sensitive mount mode)
                    return True
    except Exception:
        pass
    return None


def _is_darwin_dir_normalization_insensitive(target_dir: Path) -> bool:
    if sys.platform != 'darwin':
        return False
    try:
        with os.scandir(target_dir) as it:
            dir_entries = list(it)
        entry_names = {e.name for e in dir_entries}
        for entry in dir_entries:
            nfc = unicodedata.normalize('NFC', entry.name)
            nfd = unicodedata.normalize('NFD', entry.name)
            if nfc != nfd:
                alt = nfd if entry.name == nfc else nfc
                if alt in entry_names:
                    return False
                id_orig = _inode_id_nofollow(target_dir / entry.name)
                id_alt = _inode_id_nofollow(target_dir / alt)
                if id_orig is not None and id_alt is not None:
                    return id_orig == id_alt
                return False
    except OSError:
        pass
    if hasattr(os, 'uname'):
        with contextlib.suppress(Exception):
            if os.uname().sysname == 'Darwin':
                import platform

                libc = ctypes.CDLL(None, use_errno=True)
                arch = platform.machine().lower()
                statfs_fn = getattr(libc, 'statfs$INODE64', None) or (
                    getattr(libc, 'statfs', None) if arch in {'arm64', 'aarch64'} else getattr(libc, 'statfs64', None)
                )
                if statfs_fn is not None:
                    buf = ctypes.create_string_buffer(2560)
                    statfs_fn.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
                    statfs_fn.restype = ctypes.c_int
                    if statfs_fn(os.fsencode(target_dir), buf) == 0:
                        raw_fs = buf.raw[72:88].split(b'\x00', 1)[0]
                        if raw_fs and all(32 < b < 127 for b in raw_fs):
                            return raw_fs.decode('ascii').lower() in {'apfs', 'hfs'}
    return True


def _query_dir_ci_mode(existing_path: Path) -> str:
    """Return `'sensitive'`, `'darwin_sensitive_nfc'`, `'simple_exact'`, `'simple_nfc'`, or `'full_casefold'`."""
    if _is_win_unc_or_device_path(str(existing_path)):
        return 'simple_exact' if os.name == 'nt' else 'sensitive'
    target_dir = existing_path
    while not _is_real_dir_nofollow(target_dir):
        parent_dir = target_dir.parent
        if parent_dir == target_dir:
            break
        if _lexists(target_dir) and _is_reparse_or_symlink(target_dir):
            res_anc = _resolve_existing_ancestor_local(target_dir)
            if res_anc is not None and _is_real_dir_nofollow(res_anc):
                target_dir = res_anc
                break
        target_dir = parent_dir
    if _is_real_dir_nofollow(target_dir):
        if os.name == 'nt':
            nt_ci = _query_win_dir_case_insensitive(target_dir)
            if nt_ci is not None:
                return 'simple_exact' if nt_ci else 'sensitive'
        elif hasattr(os, 'pathconf') and 'PC_CASE_SENSITIVE' in getattr(os, 'pathconf_names', {}):
            try:
                is_ci = os.pathconf(str(target_dir), 'PC_CASE_SENSITIVE') == 0
                if not is_ci:
                    if sys.platform == 'darwin' and _is_darwin_dir_normalization_insensitive(target_dir):
                        return 'darwin_sensitive_nfc'
                    return 'sensitive'
                return 'simple_nfc' if sys.platform == 'darwin' else 'simple_exact'
            except OSError:
                pass
        if sys.platform.startswith('linux'):
            try:
                import array
                import fcntl

                fd = os.open(str(target_dir), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0))
                try:
                    buf = array.array('L', [0])
                    # FS_IOC_GETFLAGS on 64-bit/32-bit Linux; FS_CASEFOLD_FL = 0x40000000
                    ioctl_cmd = 0x80086601 if buf.itemsize == 8 else 0x80046601
                    fcntl.ioctl(fd, ioctl_cmd, buf, True)
                    if bool(buf[0] & 0x40000000):
                        return 'full_casefold'
                finally:
                    os.close(fd)
            except OSError:
                pass
        try:
            with os.scandir(target_dir) as it:
                dir_entries = list(it)
            entry_names = {e.name for e in dir_entries}
            for entry in dir_entries:
                ch_swapped = _ascii_swapcase(entry.name)
                if ch_swapped != entry.name:
                    if ch_swapped in entry_names:
                        if sys.platform == 'darwin' and _is_darwin_dir_normalization_insensitive(target_dir):
                            return 'darwin_sensitive_nfc'
                        return 'sensitive'
                    id_ch = _inode_id_nofollow(target_dir / entry.name)
                    id_ch_alt = _inode_id_nofollow(target_dir / ch_swapped)
                    if id_ch is not None and id_ch_alt is not None and id_ch == id_ch_alt:
                        return 'simple_nfc' if sys.platform == 'darwin' else 'simple_exact'
                    if sys.platform == 'darwin' and _is_darwin_dir_normalization_insensitive(target_dir):
                        return 'darwin_sensitive_nfc'
                    return 'sensitive'
        except OSError:
            pass
        if sys.platform.startswith('linux'):
            linux_fs_ci = _is_linux_fs_inherently_case_insensitive(target_dir)
            if linux_fs_ci is not None:
                return 'simple_exact' if linux_fs_ci else 'sensitive'
            return 'sensitive'
        if os.name == 'nt':
            return 'simple_exact'
        if sys.platform == 'darwin':
            return 'simple_nfc'
        return 'sensitive'
    if os.name == 'nt':
        return 'simple_exact'
    if sys.platform == 'darwin':
        return 'simple_nfc'
    return 'sensitive'


def _is_case_insensitive_location(existing_path: Path) -> bool:
    return _query_dir_ci_mode(existing_path) not in {'sensitive', 'darwin_sensitive_nfc'}


def _anchor_local_path(path: Path) -> Path:
    clean = _strip_win_local_verbatim_path(path)
    s = str(clean)
    if _is_win_unc_or_device_path(s):
        return clean
    if os.name == 'nt':
        return _strip_win_local_verbatim_path(Path(os.path.abspath(s)))
    base = clean if clean.is_absolute() else (Path(os.getcwd()) / clean)
    parts = base.parts
    if not parts:
        return base
    cur = Path(parts[0])
    for idx, seg in enumerate(parts[1:], start=1):
        if seg in {'', '.'}:
            if _lexists(cur) and not _is_reparse_or_symlink(cur) and not cur.is_dir():
                rem = parts[idx + 1 :]
                return cur.joinpath('.', *rem) if rem else cur
            continue
        if seg == '..':
            rem = parts[idx + 1 :]
            if not _lexists(cur):
                return cur.joinpath('..', *rem)
            try:
                if not cur.is_dir():
                    return cur.joinpath('..', *rem)
                cur = Path(os.path.realpath(cur, strict=True)).parent
            except OSError:
                return cur.joinpath('..', *rem)
            continue
        cand_next = cur / seg
        if _is_darwin_system_root_alias(cand_next):
            cur = Path('/private') / cand_next.name
            continue
        cur = cand_next
    return cur


def _split_existing_ancestor_and_missing_tail(anchored: Path) -> tuple[Path | None, list[str]]:
    cur = anchored
    tail_rev: list[str] = []
    while not _lexists(cur):
        parent = cur.parent
        if parent == cur:
            return None, list(reversed(tail_rev))
        tail_rev.append(cur.name)
        cur = parent
    return cur, list(reversed(tail_rev))


def _is_unicode_default_ignorable(ch: str) -> bool:
    cp = ord(ch)
    if (
        cp in {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2065, 0x3164, 0xFFA0}
        or (0x180B <= cp <= 0x180F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFFF0 <= cp <= 0xFFF8)
        or (0xE0000 <= cp <= 0xE0FFF)
    ):
        return True
    if unicodedata.category(ch) == 'Cf':
        if (
            (0x0600 <= cp <= 0x0605)
            or cp in {0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD}
            or (0xFFF9 <= cp <= 0xFFFB)
            or (0x13430 <= cp <= 0x13440)
        ):
            return False
        return True
    return False


def _unicode_canonical_caseless_key(text: str) -> str:
    nfd_clean = ''.join(ch for ch in unicodedata.normalize('NFD', text) if not _is_unicode_default_ignorable(ch))
    folded = ''.join(ch for ch in nfd_clean.casefold() if not _is_unicode_default_ignorable(ch))
    return unicodedata.normalize('NFC', unicodedata.normalize('NFD', folded))


_WIN_RTL_UPCASE_FN = None


@functools.lru_cache(maxsize=4096)
def _simple_bmp_upcase_char(ch: str) -> str:
    global _WIN_RTL_UPCASE_FN
    cp = ord(ch)
    if cp > 0xFFFF:
        return ch
    if os.name == 'nt':
        if _WIN_RTL_UPCASE_FN is None:
            ntdll = ctypes.WinDLL('ntdll')
            fn = ntdll.RtlUpcaseUnicodeChar
            fn.argtypes = [ctypes.c_uint16]
            fn.restype = ctypes.c_uint16
            _WIN_RTL_UPCASE_FN = fn
        return chr(int(_WIN_RTL_UPCASE_FN(cp)) & 0xFFFF)
    u = ch.upper()
    if len(u) == 1 and ord(u) <= 0xFFFF:
        return u
    t = ch.title()
    if len(t) == 1 and ord(t) <= 0xFFFF:
        return t
    return ch


def _fs_ci_segment_key(seg: str, mode: str | None = None) -> str:
    eff_mode = mode or ('simple_nfc' if sys.platform == 'darwin' else 'simple_exact')
    if eff_mode == 'sensitive':
        return seg
    if eff_mode == 'darwin_sensitive_nfc':
        return unicodedata.normalize('NFC', seg)
    if eff_mode == 'full_casefold':
        return _unicode_canonical_caseless_key(seg)
    if eff_mode == 'simple_nfc':
        src_seg = unicodedata.normalize('NFC', seg)
        return ''.join((u if len(u := ch.upper()) == 1 else (t if len(t := ch.title()) == 1 else ch)) for ch in src_seg)
    # NTFS/FAT/exFAT `$UpCase` maps individual 16-bit UTF-16 BMP code units (<= U+FFFF) 1-to-1; supplementary planes are unchanged.
    return ''.join(_simple_bmp_upcase_char(ch) for ch in seg)


def _same_fs_entry(path_a: Path, path_b: Path) -> bool:
    ca = _anchor_local_path(path_a)
    cb = _anchor_local_path(path_b)
    if str(ca) == str(cb):
        return True
    if _is_win_unc_or_device_path(str(ca)) or _is_win_unc_or_device_path(str(cb)):
        return _norm_key(ca) == _norm_key(cb)
    id_a = _inode_id_nofollow(ca)
    id_b = _inode_id_nofollow(cb)
    if id_a is not None and id_b is not None:
        return id_a == id_b
    if (id_a is None) != (id_b is None):
        return False
    anc_a, tail_a = _split_existing_ancestor_and_missing_tail(ca)
    anc_b, tail_b = _split_existing_ancestor_and_missing_tail(cb)
    if anc_a is None or anc_b is None or not tail_a or len(tail_a) != len(tail_b):
        return False
    phys_a = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(anc_a))))
    phys_b = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(anc_b))))
    if _is_win_unc_or_device_path(str(phys_a)) or _is_win_unc_or_device_path(str(phys_b)):
        return False
    id_pa = _inode_id_nofollow(phys_a)
    id_pb = _inode_id_nofollow(phys_b)
    if id_pa is None or id_pb is None or id_pa != id_pb or not _is_real_dir_nofollow(phys_a):
        return False
    parent_mode = _query_dir_ci_mode(phys_a)
    for seg_a, seg_b in zip(tail_a, tail_b):
        if seg_a != seg_b:
            if parent_mode == 'sensitive' or _fs_ci_segment_key(seg_a, parent_mode) != _fs_ci_segment_key(
                seg_b, parent_mode
            ):
                return False
    return True


def _resolve_existing_ancestor_local(anchored: Path) -> Path | None:
    if _is_win_unc_or_device_path(str(anchored)):
        return None
    anc, tail = _split_existing_ancestor_and_missing_tail(anchored)
    if anc is None:
        return None
    res_str = _fast_resolve_str(str(anc))
    if _is_win_unc_or_device_path(res_str):
        return None
    phys_anc = _strip_win_local_verbatim_path(Path(res_str))
    return phys_anc.joinpath(*tail) if tail else phys_anc


def _has_any_symlink_component(anchored: Path) -> bool:
    if _is_win_unc_or_device_path(str(anchored)):
        return False
    for cur in (anchored, *anchored.parents):
        if _lexists(cur) and _is_reparse_or_symlink(cur):
            return True
        if cur.parent == cur:
            break
    return False


def _is_same_or_descendant_fs(candidate: Path, root: Path) -> bool:
    cand = _anchor_local_path(candidate)
    rt = _anchor_local_path(root)
    if str(cand) == str(rt):
        return True
    if _is_win_unc_or_device_path(str(rt)) or _is_win_unc_or_device_path(str(cand)):
        cand_key = _norm_key(cand).rstrip('\\/')
        rt_key = _norm_key(rt).rstrip('\\/')
        sep = '\\' if os.name == 'nt' else '/'
        return cand_key == rt_key or cand_key.startswith(rt_key + sep)
    rt_targets: list[Path] = [rt]
    if _has_any_symlink_component(rt):
        phys_rt = _resolve_existing_ancestor_local(rt)
        if phys_rt is not None and str(phys_rt) != str(rt):
            rt_targets.append(phys_rt)
    rt_ids = {rid for r_cand in rt_targets if (rid := _inode_id_nofollow(r_cand)) is not None}
    if rt_ids:
        saw_cand_link = False
        for cur in (cand, *cand.parents):
            if any(str(cur) == str(r_cand) for r_cand in rt_targets):
                return True
            if _lexists(cur):
                if _is_reparse_or_symlink(cur):
                    saw_cand_link = True
                cur_id = _inode_id_nofollow(cur)
                if cur_id is not None and cur_id in rt_ids:
                    return True
            if cur.parent == cur:
                break
        if saw_cand_link:
            phys_cand = _resolve_existing_ancestor_local(cand)
            if phys_cand is not None and str(phys_cand) != str(cand):
                for cur in (phys_cand, *phys_cand.parents):
                    if any(str(cur) == str(r_cand) for r_cand in rt_targets):
                        return True
                    cur_id = _inode_id_nofollow(cur)
                    if cur_id is not None and cur_id in rt_ids:
                        return True
                    if cur.parent == cur:
                        break
        return False
    cand_chains: list[Path] = [cand]
    if _has_any_symlink_component(cand):
        phys_cand = _resolve_existing_ancestor_local(cand)
        if phys_cand is not None and str(phys_cand) != str(cand):
            cand_chains.append(phys_cand)
    for c_base in cand_chains:
        for cur in (c_base, *c_base.parents):
            if any(_same_fs_entry(cur, r_cand) for r_cand in rt_targets):
                return True
            if cur.parent == cur:
                break
    return False


def _has_regular_descendant_nofollow(base_dir: Path, rel_parts: tuple[str, ...]) -> bool:
    if _is_win_unc_or_device_path(str(base_dir)) or not _is_real_dir_nofollow(base_dir):
        return False
    cur = base_dir
    for seg in rel_parts[:-1]:
        cur = cur / seg
        if _is_win_unc_or_device_path(str(cur)) or not _is_real_dir_nofollow(cur):
            return False
    leaf = cur / rel_parts[-1]
    return not _is_win_unc_or_device_path(str(leaf)) and _is_regular_file_nofollow(leaf)


def _canonical_smard_repo_root(src_resolved: Path) -> Path | None:
    if _is_win_unc_or_device_path(str(src_resolved)) or _path_has_win_unc_reparse_target(src_resolved):
        return None
    parents = src_resolved.parents
    if len(parents) < 2:
        return None
    cand_repo = parents[1]
    if _is_win_unc_or_device_path(str(cand_repo)) or _path_has_win_unc_reparse_target(cand_repo):
        return None
    if not _is_real_dir_nofollow(cand_repo):
        return None
    if _is_real_dir_nofollow(src_resolved.parent) and _is_regular_file_nofollow(src_resolved.parent / 'sync-method.ps1'):
        return cand_repo
    if _has_regular_descendant_nofollow(cand_repo, ('METHODOLOGY.md',)) and _has_regular_descendant_nofollow(
        cand_repo, ('docs', 'production-workflow', 'SESSION-MEMORY.md')
    ):
        return cand_repo
    return None


def _discover_forbidden_locations_with_common_dirs(source: Path = SOURCE) -> tuple[list[Path], list[Path], list[Path]]:
    """Return `(exact_forbidden_dirs, forbidden_subtrees, forbidden_common_git_dirs)`."""
    if _is_win_unc_or_device_path(str(source)) or _path_has_win_unc_reparse_target(source):
        opt_repo_root = None
    else:
        res_src_str = _fast_resolve_str(str(source))
        if _is_win_unc_or_device_path(res_src_str):
            opt_repo_root = None
        else:
            opt_repo_root = _canonical_smard_repo_root(_strip_win_local_verbatim_path(Path(res_src_str)))
    home_path: Path | None = None
    try:
        raw_home = str(Path.home())
        if not _is_win_unc_or_device_path(raw_home) and not _path_has_win_unc_reparse_target(Path(raw_home)):
            res_home = _fast_resolve_str(raw_home)
            if not _is_win_unc_or_device_path(res_home):
                cand_hp = _strip_win_local_verbatim_path(Path(res_home))
                if not _path_has_win_unc_reparse_target(cand_hp):
                    home_path = cand_hp
    except Exception:
        home_path = None

    exact_dirs: list[Path] = []
    exact_seen: set[tuple] = set()
    subtrees: list[Path] = []
    subtree_seen: set[tuple] = set()
    common_git_dirs: list[Path] = []
    common_seen: set[tuple] = set()

    def _add_exact(p: Path) -> None:
        s = str(p)
        if _is_win_unc_or_device_path(s) or _path_has_win_unc_reparse_target(p):
            return
        r = _strip_win_local_verbatim_path(Path(os.path.abspath(_strip_win_local_verbatim_str(s))))
        if _is_win_unc_or_device_path(str(r)) or _path_has_win_unc_reparse_target(r):
            return
        k = _fs_dedup_key(r)
        if k not in exact_seen:
            exact_seen.add(k)
            exact_dirs.append(r)

    def _add_subtree(p: Path, *, guard_broad_root: bool = False, prevalidated_local: bool = False) -> None:
        s = str(p)
        if _is_win_unc_or_device_path(s):
            return
        if not prevalidated_local and _path_has_win_unc_reparse_target(p):
            return
        if prevalidated_local:
            r = _strip_win_local_verbatim_path(p)
        else:
            r = _strip_win_local_verbatim_path(Path(_fast_resolve_str(s)))
        if _is_win_unc_or_device_path(str(r)) or _path_has_win_unc_reparse_target(r):
            return
        if r.parent == r:
            _add_exact(r)
            return
        if guard_broad_root and home_path is not None and _same_fs_entry(r, home_path):
            _add_exact(r)
            return
        k = _fs_dedup_key(r)
        if k not in subtree_seen:
            subtree_seen.add(k)
            subtrees.append(r)

    def _add_common_git_dir(p: Path) -> None:
        r = _strip_win_local_verbatim_path(p)
        if _is_win_unc_or_device_path(str(r)) or _path_has_win_unc_reparse_target(r):
            return
        k = _fs_dedup_key(r)
        if k not in common_seen:
            common_seen.add(k)
            common_git_dirs.append(r)

    cwd_path = Path.cwd()
    _add_exact(cwd_path)
    _add_subtree(cwd_path, guard_broad_root=True)
    if home_path is not None:
        _add_exact(home_path)

    scan_roots: list[tuple[Path, bool]] = [(source, False)]
    if opt_repo_root is not None:
        scan_roots.append((opt_repo_root, False))
    scan_roots.append((cwd_path, True))

    for cand_root, is_cwd in scan_roots:
        if _is_win_unc_or_device_path(str(cand_root)) or _path_has_win_unc_reparse_target(cand_root):
            continue
        cur = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(cand_root))))
        if _is_win_unc_or_device_path(str(cur)) or _path_has_win_unc_reparse_target(cur):
            continue
        if not is_cwd:
            _add_subtree(cur, prevalidated_local=True)
        for anc in (cur, *cur.parents):
            if _path_has_win_unc_reparse_target(anc):
                break
            dot_git = anc / '.git'
            if _path_has_win_unc_reparse_target(dot_git):
                _add_subtree(anc, guard_broad_root=is_cwd, prevalidated_local=True)
                if anc.parent == anc:
                    break
                continue
            if not _lexists(dot_git):
                if anc.parent == anc:
                    break
                continue
            _add_subtree(anc, guard_broad_root=is_cwd, prevalidated_local=True)
            discovered_gds, active_gd, common_dir = _inspect_dot_git_details(anc, strict=False)
            for dg_item in discovered_gds:
                _add_subtree(dg_item, guard_broad_root=True, prevalidated_local=True)
            has_common_wt_cfg = False
            if common_dir is not None and _is_real_dir_nofollow(common_dir):
                _add_subtree(common_dir, guard_broad_root=True, prevalidated_local=True)
                if (not is_cwd or anc.parent != anc) and not (
                    is_cwd and home_path is not None and _same_fs_entry(anc, home_path)
                ):
                    _add_common_git_dir(common_dir)
                if common_dir.name == '.git' or (os.name == 'nt' and common_dir.name.lower() == '.git'):
                    _add_subtree(common_dir.parent, guard_broad_root=True, prevalidated_local=True)
                common_wts, has_common_wt_cfg = _extract_git_config_core_worktrees_with_flag(common_dir)
                for cfg_wt in common_wts:
                    _add_subtree(cfg_wt, guard_broad_root=True, prevalidated_local=True)
                if active_gd is not None and _is_real_dir_nofollow(active_gd) and not _same_fs_entry(active_gd, common_dir):
                    active_wts, _ = _extract_git_config_core_worktrees_with_flag(
                        active_gd,
                        force_worktree_cfg=has_common_wt_cfg,
                    )
                    for cfg_wt in active_wts:
                        _add_subtree(cfg_wt, guard_broad_root=True, prevalidated_local=True)
                wt_dir = common_dir / 'worktrees'
                if not _path_has_win_unc_reparse_target(wt_dir):
                    wt_dir_phys = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(wt_dir))))
                    if not _is_win_unc_or_device_path(str(wt_dir_phys)) and _is_real_dir_nofollow(wt_dir_phys):
                        try:
                            wt_entries = sorted(wt_dir_phys.iterdir())
                        except OSError as exc:
                            raise ValueError(f'Unable to enumerate Git worktrees directory {wt_dir_phys}: {exc}') from exc
                        for wt_e in wt_entries:
                            if _path_has_win_unc_reparse_target(wt_e):
                                continue
                            wt_e_phys = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(wt_e))))
                            if _is_win_unc_or_device_path(str(wt_e_phys)) or not _is_real_dir_nofollow(wt_e_phys):
                                continue
                            wt_e_cfg_wts, _ = _extract_git_config_core_worktrees_with_flag(
                                wt_e_phys,
                                force_worktree_cfg=has_common_wt_cfg,
                            )
                            for cfg_wt in wt_e_cfg_wts:
                                _add_subtree(cfg_wt, guard_broad_root=True, prevalidated_local=True)
                            raw_gdf = _read_git_metadata_file_local(wt_e_phys / 'gitdir')
                            if raw_gdf is not None:
                                raw = _decode_git_metadata_line(raw_gdf, strip_gitdir_prefix=False)
                                if raw is None:
                                    continue
                                for gp in _resolve_local_git_pointer_targets(wt_e_phys, raw):
                                    _add_subtree(gp, guard_broad_root=True, prevalidated_local=True)
                                    if gp.name == '.git' or (os.name == 'nt' and gp.name.lower() == '.git'):
                                        _add_subtree(gp.parent, guard_broad_root=True, prevalidated_local=True)
            if anc.parent == anc:
                break
    return exact_dirs, subtrees, common_git_dirs


def _discover_forbidden_locations(source: Path = SOURCE) -> tuple[list[Path], list[Path]]:
    exact_dirs, subtrees, _ = _discover_forbidden_locations_with_common_dirs(source)
    return exact_dirs, subtrees


def _belongs_to_any_common_git_dir(candidate_path: Path, common_git_dirs: list[Path]) -> bool:
    if not common_git_dirs:
        return False
    clean = _anchor_local_path(candidate_path)
    for anc in (clean, *clean.parents):
        if _lexists(anc / '.git'):
            _, cand_common = _inspect_dot_git_marker(anc)
            if cand_common is not None and any(_same_fs_entry(cand_common, cgd) for cgd in common_git_dirs):
                return True
        if anc.parent == anc:
            break
    return False


def _discover_forbidden_worktrees(source: Path = SOURCE) -> list[Path]:
    exact_dirs, subtrees = _discover_forbidden_locations(source)
    out: list[Path] = []
    seen: set[tuple] = set()
    for item in (*exact_dirs, *subtrees):
        k = _fs_dedup_key(item)
        if k not in seen:
            seen.add(k)
            out.append(item)
    return out


def _is_forbidden_dir(
    dir_res: Path,
    exact_dirs: list[Path],
    subtrees: list[Path],
    common_git_dirs: list[Path] | None = None,
) -> bool:
    clean_dir = _strip_win_local_verbatim_path(dir_res)
    if any(_same_fs_entry(clean_dir, ed) for ed in exact_dirs):
        return True
    if any(_is_same_or_descendant_fs(clean_dir, fr) for fr in subtrees):
        return True
    return bool(common_git_dirs and _belongs_to_any_common_git_dir(clean_dir, common_git_dirs))


def _enumerate_win_hardlink_paths(clean_exe: Path) -> list[Path] | None:
    from ctypes import wintypes

    try:
        raw_res = str(clean_exe.resolve(strict=True))
    except OSError:
        return None
    if _is_win_unc_or_device_path(raw_res):
        return None
    resolved_exe = _strip_win_local_verbatim_path(Path(raw_res))
    if not resolved_exe.drive:
        return None
    verbatim_arg = resolved_exe if str(resolved_exe).startswith('\\\\?\\') else Path('\\\\?\\' + str(resolved_exe))

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    get_vol_path = k32.GetVolumePathNameW
    get_vol_path.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    get_vol_path.restype = wintypes.BOOL
    find_first = k32.FindFirstFileNameW
    find_first.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR]
    find_first.restype = wintypes.HANDLE
    find_next = k32.FindNextFileNameW
    find_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR]
    find_next.restype = wintypes.BOOL
    find_close = k32.FindClose
    find_close.argtypes = [wintypes.HANDLE]
    find_close.restype = wintypes.BOOL

    file_arg = str(verbatim_arg)
    vol_cap = max(1024, len(file_arg) + 64)
    vol_buf = ctypes.create_unicode_buffer(vol_cap)
    if not get_vol_path(file_arg, vol_buf, vol_cap) or not vol_buf.value:
        return None
    vol_root_str = _strip_win_local_verbatim_str(vol_buf.value)
    if _is_win_unc_or_device_path(vol_root_str):
        return None
    vol_root = Path(vol_root_str)

    invalid_handle = wintypes.HANDLE(-1).value
    buf_cap = max(1024, len(file_arg) + 256)
    str_len = wintypes.DWORD(buf_cap)
    buf = ctypes.create_unicode_buffer(buf_cap)
    ctypes.set_last_error(0)
    handle = find_first(file_arg, 0, ctypes.byref(str_len), buf)
    if handle == invalid_handle or handle is None:
        if ctypes.get_last_error() == 234 and str_len.value > 0:
            buf_cap = int(str_len.value) + 16
            str_len = wintypes.DWORD(buf_cap)
            buf = ctypes.create_unicode_buffer(buf_cap)
            ctypes.set_last_error(0)
            handle = find_first(file_arg, 0, ctypes.byref(str_len), buf)
    if handle == invalid_handle or handle is None:
        return None

    links: list[Path] = []
    try:
        while True:
            rel_link = buf.value
            if not rel_link:
                return None
            links.append(vol_root / rel_link.lstrip('\\/'))
            str_len = wintypes.DWORD(buf_cap)
            ctypes.set_last_error(0)
            ok = find_next(handle, ctypes.byref(str_len), buf)
            if not ok:
                err = ctypes.get_last_error()
                if err == 38:  # ERROR_HANDLE_EOF
                    break
                if err == 234 and str_len.value > 0:  # ERROR_MORE_DATA
                    buf_cap = int(str_len.value) + 16
                    str_len = wintypes.DWORD(buf_cap)
                    buf = ctypes.create_unicode_buffer(buf_cap)
                    ctypes.set_last_error(0)
                    if find_next(handle, ctypes.byref(str_len), buf):
                        continue
                return None
    finally:
        find_close(handle)
    return links


def _has_hardlink_in_forbidden_locations(
    clean_exe: Path,
    exact_dirs: list[Path],
    subtrees: list[Path],
    common_git_dirs: list[Path] | None = None,
    *,
    extra_safe_dirs: tuple[Path, ...] | list[Path] = (),
    max_entries: int = 500000,
) -> bool:
    try:
        st = os.lstat(clean_exe)
    except OSError:
        return True
    if getattr(st, 'st_nlink', 1) <= 1:
        return False
    if max_entries <= 0 or not st.st_ino:
        return True

    if os.name == 'nt':
        win_links = _enumerate_win_hardlink_paths(clean_exe)
        if not win_links or len(win_links) > max_entries:
            return True
        for lp in win_links:
            lp_clean = _strip_win_local_verbatim_path(Path(_fast_resolve_str(str(lp))))
            lp_stem = lp_clean.name.split('.', 1)[0].strip().lower()
            if lp_stem in _FORBIDDEN_SHELL_INTERPRETER_STEMS or lp_clean.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
                return True
            if any(_same_fs_entry(lp_clean.parent, ed) for ed in exact_dirs):
                return True
            if any(_is_same_or_descendant_fs(lp_clean, fr) for fr in subtrees):
                return True
            if common_git_dirs and _belongs_to_any_common_git_dir(lp_clean, common_git_dirs):
                return True
        return False

    target_id = (st.st_dev, st.st_ino)
    target_ino = st.st_ino
    required_links = int(st.st_nlink)
    safe_sibling_dirs: list[Path] = [clean_exe.parent]
    pkg_prefix = clean_exe.parent.parent
    if pkg_prefix != clean_exe.parent:
        safe_sibling_dirs.append(pkg_prefix / 'libexec' / 'git-core')
        safe_sibling_dirs.append(pkg_prefix / 'lib' / 'git-core')
    if extra_safe_dirs:
        safe_sibling_dirs.extend(extra_safe_dirs)
    seen_safe_dir_ids: set[tuple[int, int]] = set()
    accounted_safe_links = 0
    scanned = 0
    for cand_dir in safe_sibling_dirs:
        if accounted_safe_links >= required_links:
            return False
        if not _lexists(cand_dir) or _is_reparse_or_symlink(cand_dir):
            continue
        try:
            d_st = os.lstat(cand_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(d_st.st_mode) or d_st.st_dev != st.st_dev or not d_st.st_ino:
            continue
        d_id = (d_st.st_dev, d_st.st_ino)
        if d_id in seen_safe_dir_ids:
            continue
        if _is_posix_world_writable(cand_dir) or _is_forbidden_dir(cand_dir, exact_dirs, subtrees, common_git_dirs):
            continue
        seen_safe_dir_ids.add(d_id)
        try:
            with os.scandir(cand_dir) as it:
                for entry in it:
                    scanned += 1
                    if scanned > max_entries:
                        return True
                    if entry.inode() != target_ino or entry.is_symlink():
                        continue
                    ep = Path(entry.path)
                    if not _is_reparse_or_symlink(ep) and not entry.is_dir(follow_symlinks=False):
                        if _inode_id_nofollow(ep) == target_id:
                            if entry.name.split('.', 1)[0].strip().lower() in _FORBIDDEN_SHELL_INTERPRETER_STEMS:
                                return True
                            accounted_safe_links += 1
                            if accounted_safe_links >= required_links:
                                return False
        except OSError:
            return True
    return accounted_safe_links < required_links


def _collect_posix_hop_entries(path: Path, *, max_hops: int = 40) -> tuple[list[Path], list[Path]] | None:
    if os.name == 'nt':
        return [_strip_win_local_verbatim_path(path)], []
    clean = path if path.is_absolute() else (Path.cwd() / path)
    parts = clean.parts
    if not parts:
        return [clean], []
    cur = Path('/') if parts[0].startswith('/') else Path(parts[0])
    pending: list[str] = list(parts[1:])
    hops_out: list[Path] = [clean]
    traversed_dirs_out: list[Path] = []
    hops = 0
    while pending:
        seg = pending.pop(0)
        if seg in {'', '.'}:
            if _lexists(cur) and not _is_reparse_or_symlink(cur) and not cur.is_dir():
                return None
            continue
        if seg == '..':
            if not _lexists(cur) or _is_reparse_or_symlink(cur) or not cur.is_dir():
                hops_out.append(cur.joinpath('..', *pending))
                return hops_out, traversed_dirs_out
            if cur != Path('/') and not _is_darwin_system_root_alias(cur):
                traversed_dirs_out.append(cur)
            cur = cur.parent
            continue
        nxt = cur / seg
        if _lexists(nxt) and _is_reparse_or_symlink(nxt):
            hops += 1
            if hops > max_hops:
                return None
            try:
                raw_link = os.readlink(nxt)
            except OSError:
                return None
            if not raw_link or '\x00' in raw_link:
                return None
            if _is_darwin_system_root_alias(nxt):
                cur = Path('/private') / nxt.name
                continue
            hops_out.append(nxt)
            tp = Path(raw_link)
            if tp.is_absolute():
                cur = Path('/')
                pending = [*tp.parts[1:], *pending]
            else:
                pending = [*tp.parts, *pending]
            continue
        if pending and _lexists(nxt) and not _is_darwin_system_root_alias(nxt):
            traversed_dirs_out.append(nxt)
        cur = nxt
    hops_out.append(cur)
    return hops_out, traversed_dirs_out


def _has_unsafe_or_forbidden_posix_hops(
    candidate: Path,
    exact_dirs: list[Path],
    subtrees: list[Path],
    common_git_dirs: list[Path] | None = None,
    *,
    require_existing: bool = True,
    extra_safe_dirs: tuple[Path, ...] | list[Path] = (),
) -> bool:
    collected = _collect_posix_hop_entries(candidate)
    if collected is None:
        return True
    hop_entries, traversed_dirs = collected
    for td in traversed_dirs:
        if _is_win_unc_or_device_path(str(td)):
            return True
        if _lexists(td) and _is_posix_unprotected_writable_ancestor(td):
            return True
        if any(_is_same_or_descendant_fs(td, fr) for fr in subtrees):
            return True
        if common_git_dirs and _belongs_to_any_common_git_dir(td, common_git_dirs):
            return True
    for hp in hop_entries:
        if _is_win_unc_or_device_path(str(hp)):
            return True
        if require_existing and not _lexists(hp):
            return True
        if _lexists(hp) and not _is_reparse_or_symlink(hp) and _is_posix_world_writable(hp):
            return True
        if _lexists(hp.parent) and _is_posix_world_writable(hp.parent):
            return True
        if os.name != 'nt':
            for anc in hp.parents:
                if _is_darwin_system_root_alias(anc):
                    continue
                if _lexists(anc) and _is_posix_unprotected_writable_ancestor(anc):
                    return True
        if _is_forbidden_executable(
            hp, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=extra_safe_dirs
        ) or _is_forbidden_dir(
            hp, exact_dirs, subtrees, common_git_dirs
        ):
            return True
    return False


def _is_forbidden_executable(
    exe_res: Path,
    exact_dirs: list[Path],
    subtrees: list[Path],
    common_git_dirs: list[Path] | None = None,
    *,
    extra_safe_dirs: tuple[Path, ...] | list[Path] = (),
) -> bool:
    clean_exe = _strip_win_local_verbatim_path(exe_res)
    if any(_same_fs_entry(clean_exe.parent, ed) for ed in exact_dirs):
        return True
    if any(_is_same_or_descendant_fs(clean_exe, fr) for fr in subtrees):
        return True
    if common_git_dirs and _belongs_to_any_common_git_dir(clean_exe, common_git_dirs):
        return True
    return _lexists(clean_exe) and _has_hardlink_in_forbidden_locations(
        clean_exe, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=extra_safe_dirs
    )


def _split_env_path_entries(raw_path: str) -> list[str]:
    if not raw_path:
        return []
    if os.name != 'nt':
        return raw_path.split(os.pathsep)
    entries: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for ch in raw_path:
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if ch == ';' and not in_quotes:
            entries.append(''.join(buf))
            buf = []
        else:
            buf.append(ch)
    if not in_quotes:
        entries.append(''.join(buf))
    return entries


def _is_dot_git_alias(name: str) -> bool:
    trimmed = name.rstrip(' .') if os.name == 'nt' else name
    return _unicode_canonical_caseless_key(trimmed) == '.git'


def _is_node_modules_alias(seg: str) -> bool:
    trimmed = seg.rstrip(' .') if os.name == 'nt' else seg
    return _unicode_canonical_caseless_key(trimmed) == 'node_modules'


def _sanitize_trusted_path_dirs(source: Path = SOURCE) -> list[Path]:
    exact_dirs, subtrees, common_git_dirs = _discover_forbidden_locations_with_common_dirs(source)
    raw_path = os.environ.get('PATH', '')
    trusted_dirs: list[Path] = []
    if not raw_path:
        return trusted_dirs
    for raw_dir in _split_env_path_entries(raw_path):
        try:
            if os.name == 'nt':
                d = raw_dir.strip(' \t')
                if not d or d in {'.', './', '.\\'}:
                    continue
            else:
                d = raw_dir
                if not d or d in {'.', './'}:
                    continue
            if _is_win_unc_or_device_path(d):
                continue
            dp = _strip_win_local_verbatim_path(Path(d))
            if not dp.is_absolute():
                continue
            validated_dp = _assert_no_symlink_ancestors(dp)
            if any(_is_node_modules_alias(seg) for seg in validated_dp.parts):
                continue
            if not _is_real_dir_nofollow(validated_dp):
                continue
            if _is_forbidden_dir(validated_dp, exact_dirs, subtrees, common_git_dirs):
                continue
        except (OSError, ValueError, TypeError, UnicodeError):
            continue
        try:
            raw_res = str(validated_dp.resolve(strict=True))
        except OSError:
            continue
        if _is_win_unc_or_device_path(raw_res):
            continue
        dp_res = _strip_win_local_verbatim_path(Path(raw_res))
        if any(_is_node_modules_alias(seg) for seg in dp_res.parts):
            continue
        if os.name != 'nt' and not os.access(dp_res, os.R_OK | os.X_OK):
            continue
        if _is_posix_world_writable(dp_res):
            continue
        if os.name != 'nt' and any(
            _lexists(anc) and not _is_darwin_system_root_alias(anc) and _is_posix_unprotected_writable_ancestor(anc)
            for anc in dp_res.parents
        ):
            continue
        if _is_forbidden_dir(dp_res, exact_dirs, subtrees, common_git_dirs):
            continue
        trusted_dirs.append(dp_res)
    return trusted_dirs


def _resolve_trusted_codex_argv(source: Path = SOURCE, requested_name: str | None = None) -> list[str] | None:
    exact_dirs, subtrees, common_git_dirs = _discover_forbidden_locations_with_common_dirs(source)
    trusted_dirs = _sanitize_trusted_path_dirs(source)
    if not trusted_dirs:
        return None
    if requested_name is not None:
        req = requested_name.strip()
        if (
            not req
            or '/' in req
            or '\\' in req
            or req in {'.', '..'}
            or (os.name == 'nt' and ':' in req)
            or bool(Path(req).drive)
        ):
            raise ValueError(f'Invalid relative Codex CLI executable name: {requested_name!r}')
        req_stem = Path(req).name.split('.', 1)[0].strip().lower()
        if req_stem in _FORBIDDEN_SHELL_INTERPRETER_STEMS:
            raise ValueError(f'Shell or command interpreter executable rejected: {requested_name!r}')
        req_sfx = Path(req).suffix.lower()
        if os.name == 'nt':
            if req_sfx in _FORBIDDEN_WIN_BATCH_EXTS:
                raise ValueError(f'Batch wrapper executable rejected on Windows: {requested_name!r}')
            if not req_sfx:
                names: tuple[str, ...] = (f'{req}.exe', f'{req}.com')
            elif req_sfx in _WIN_DIRECT_EXE_EXTS:
                names = (req,)
            else:
                raise ValueError(f'Unsupported Windows executable extension: {requested_name!r}')
        else:
            names = (req,)
    else:
        names = ('codex.exe', 'codex.com') if os.name == 'nt' else ('codex',)

    for dp_res in trusted_dirs:
        for n in names:
            fp = dp_res / n
            try:
                if os.name == 'nt':
                    if fp.suffix.lower() not in _WIN_DIRECT_EXE_EXTS or not _is_regular_file_nofollow(fp):
                        continue
                else:
                    if not _lexists(fp) or not fp.is_file() or not os.access(fp, os.X_OK):
                        continue
                raw_fp_res = str(fp.resolve(strict=True))
                if _is_win_unc_or_device_path(raw_fp_res):
                    continue
                fp_res = _strip_win_local_verbatim_path(Path(raw_fp_res))
                if not fp_res.is_file():
                    continue
                if (
                    fp.name.split('.', 1)[0].strip().lower() in _FORBIDDEN_SHELL_INTERPRETER_STEMS
                    or fp_res.name.split('.', 1)[0].strip().lower() in _FORBIDDEN_SHELL_INTERPRETER_STEMS
                ):
                    continue
                if os.name == 'nt' and fp_res.suffix.lower() not in _WIN_DIRECT_EXE_EXTS:
                    continue
                if os.name != 'nt' and not os.access(fp_res, os.X_OK):
                    continue
                if sys.platform == 'darwin' and (
                    str(fp).lower() in {'/usr/bin/git', '/usr/bin/xcrun'}
                    or str(fp_res).lower() in {'/usr/bin/git', '/usr/bin/xcrun'}
                    or any(
                        _same_fs_entry(p_chk, Path(sys_shim))
                        for p_chk in (fp, fp_res)
                        for sys_shim in ('/usr/bin/git', '/usr/bin/xcrun')
                    )
                ):
                    if n.lower() != 'git':
                        continue
                    resolved_clt_git: Path | None = None
                    for clt_cand_str in (
                        '/private/var/db/xcode_select_link/usr/bin/git',
                        '/Library/Developer/CommandLineTools/usr/bin/git',
                        '/Applications/Xcode.app/Contents/Developer/usr/bin/git',
                    ):
                        clt_cand = Path(clt_cand_str)
                        try:
                            if not _lexists(clt_cand):
                                continue
                            clt_res = Path(str(clt_cand.resolve(strict=True)))
                            if str(clt_res).lower() in {'/usr/bin/git', '/usr/bin/xcrun'} or any(
                                _same_fs_entry(clt_res, Path(sys_shim))
                                for sys_shim in ('/usr/bin/git', '/usr/bin/xcrun')
                            ):
                                continue
                            if not _is_regular_file_nofollow(clt_res) or not os.access(clt_res, os.X_OK):
                                continue
                            if _is_posix_world_writable(clt_res) or _is_posix_world_writable(clt_res.parent):
                                continue
                            if _has_unsafe_or_forbidden_posix_hops(
                                clt_cand,
                                exact_dirs,
                                subtrees,
                                common_git_dirs,
                                require_existing=True,
                                extra_safe_dirs=trusted_dirs,
                            ) or _is_forbidden_executable(
                                clt_res, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_dirs
                            ):
                                continue
                            resolved_clt_git = clt_res
                            break
                        except OSError:
                            continue
                    if resolved_clt_git is None:
                        continue
                    return [str(resolved_clt_git)]
                if _is_posix_world_writable(fp_res) or _is_posix_world_writable(fp_res.parent):
                    continue
                if os.name != 'nt' and _has_unsafe_or_forbidden_posix_hops(
                    fp,
                    exact_dirs,
                    subtrees,
                    common_git_dirs,
                    require_existing=True,
                    extra_safe_dirs=trusted_dirs,
                ):
                    continue
                if _is_forbidden_executable(
                    fp, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_dirs
                ) or _is_forbidden_executable(
                    fp_res, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_dirs
                ):
                    continue
                invoked_fp = fp_res if os.name == 'nt' else fp
                return [str(invoked_fp)]
            except OSError:
                continue

    if os.name == 'nt' and (requested_name is None or requested_name.strip().lower() in {'codex', 'codex.exe'}):
        for dp_res in trusted_dirs:
            codex_js = dp_res / 'node_modules' / '@openai' / 'codex' / 'bin' / 'codex.js'
            try:
                _assert_no_symlink_ancestors(codex_js)
                if not _is_regular_file_nofollow(codex_js):
                    continue
                raw_js_res = str(codex_js.resolve(strict=True))
            except (OSError, ValueError, TypeError):
                continue
            if _is_win_unc_or_device_path(raw_js_res):
                continue
            js_res = _strip_win_local_verbatim_path(Path(raw_js_res))
            try:
                if (
                    not js_res.is_file()
                    or _is_forbidden_executable(codex_js, exact_dirs, subtrees, common_git_dirs)
                    or _is_forbidden_executable(js_res, exact_dirs, subtrees, common_git_dirs)
                ):
                    continue
            except OSError:
                continue
            for node_dir in trusted_dirs:
                node_fp = node_dir / 'node.exe'
                try:
                    if _is_regular_file_nofollow(node_fp):
                        raw_node_res = str(node_fp.resolve(strict=True))
                        if _is_win_unc_or_device_path(raw_node_res):
                            continue
                        node_res = _strip_win_local_verbatim_path(Path(raw_node_res))
                        if (
                            node_res.is_file()
                            and node_res.suffix.lower() == '.exe'
                            and not _is_forbidden_executable(node_fp, exact_dirs, subtrees, common_git_dirs)
                            and not _is_forbidden_executable(node_res, exact_dirs, subtrees, common_git_dirs)
                        ):
                            return [str(node_res), str(js_res)]
                except OSError:
                    continue
    return None


def _has_git_checkout_ancestor(dir_path: Path) -> bool:
    for anc in (dir_path, *dir_path.parents):
        if _lexists(anc / '.git'):
            return True
        if anc.parent == anc:
            break
    return False


def _select_external_temp_base(excluded_root: Path) -> Path:
    ex_res = _strip_win_local_verbatim_path(excluded_root.resolve(strict=False))
    excluded_roots: list[Path] = [ex_res]
    opt_repo = _canonical_smard_repo_root(ex_res)
    if opt_repo is not None:
        repo_res = _strip_win_local_verbatim_path(opt_repo.resolve(strict=False))
        excluded_roots.append(repo_res)
        fallback_parent = repo_res.parent
    else:
        fallback_parent = ex_res.parent

    cands: list[Path] = []
    for env_key in ('TMPDIR', 'TEMP', 'TMP'):
        raw_env_tmp = os.environ.get(env_key, '')
        if raw_env_tmp and raw_env_tmp.strip() and not _is_win_unc_or_device_path(raw_env_tmp):
            cands.append(Path(raw_env_tmp))
    if os.name == 'nt':
        la = os.environ.get('LOCALAPPDATA', '')
        if la and la.strip() and not _is_win_unc_or_device_path(la):
            cands.append(Path(la) / 'Temp')
    else:
        cands.extend([Path('/tmp'), Path('/var/tmp')])
    cands.append(fallback_parent)
    for c in cands:
        try:
            if _is_win_unc_or_device_path(str(c)):
                continue
            _assert_no_symlink_ancestors(c)
            if _is_real_dir_nofollow(c) or (_is_darwin_system_root_alias(c) and c.is_dir()):
                raw_cr = str(c.resolve(strict=True))
                if _is_win_unc_or_device_path(raw_cr):
                    continue
                cr = _strip_win_local_verbatim_path(Path(raw_cr))
                if any(_is_same_or_descendant_fs(cr, ex_r) for ex_r in excluded_roots):
                    continue
                if _has_git_checkout_ancestor(cr):
                    continue
                with _private_temp_dir(prefix='.smard-codex-probe-', dir_path=cr):
                    pass
                return cr
        except (OSError, ValueError, TypeError):
            continue
    raise ValueError('No writable temporary directory outside Git checkouts and plugin tree is available')


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')


def _reject_duplicate_json_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f'Duplicate JSON key {k!r} is forbidden')
        out[k] = v
    return out


def _strict_json_loads(raw_text: str):
    try:
        obj = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f'Non-standard JSON constant: {c}')),
        )
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode('utf-8', errors='strict')
        return obj
    except UnicodeEncodeError as exc:
        raise ValueError('Unpaired Unicode surrogate rejected in strict JSON') from exc
    except RecursionError as exc:
        raise ValueError('JSON nesting depth limit exceeded') from exc


def read_manifest(source):
    if not _has_exact_case_regular_relpath_nofollow(source, '.claude-plugin/plugin.json'):
        raise ValueError('Plugin manifest .claude-plugin/plugin.json missing, symlinked, or case-mismatched')
    raw = _read_regular_file_nofollow(source / '.claude-plugin/plugin.json')
    meta = _strict_json_loads(raw.decode('utf-8'))
    if not isinstance(meta, dict) or meta.get('name') != NAME:
        raise ValueError('Unexpected plugin identity')
    raw_ver = meta.get('version')
    if not isinstance(raw_ver, str) or not _SAFE_VERSION_RE.fullmatch(raw_ver) or '..' in raw_ver:
        raise ValueError(f'Unsafe or invalid plugin version: {raw_ver!r}')
    return meta


def _is_excluded_secret_or_vcs_name(name: str) -> bool:
    if _is_dot_git_alias(name):
        return True
    low = name.lower()
    if low in _FORBIDDEN_CREDENTIAL_NAMES or low.startswith(_FORBIDDEN_CREDENTIAL_PREFIXES):
        return True
    if low.endswith(_FORBIDDEN_CREDENTIAL_SUFFIXES):
        return True
    return False


def _is_allowed_packaged_dir_rel(rel_dir: Path) -> bool:
    parts = rel_dir.parts
    for idx, seg in enumerate(parts):
        if seg.lower() in _FORBIDDEN_SNAPSHOT_DIRS or _is_excluded_secret_or_vcs_name(seg):
            return False
        if seg.startswith('.'):
            if not (idx == 1 and parts[0] == 'method' and seg == '.claude'):
                return False
    return True


def _is_allowed_packaged_file_rel(rel: Path) -> bool:
    if len(rel.parts) > 1 and not _is_allowed_packaged_dir_rel(rel.parent):
        return False
    name = rel.name
    if _is_excluded_secret_or_vcs_name(name):
        return False
    if name.startswith('.') and name != '.gitkeep':
        return False
    if name in _ALLOWED_PACKAGED_EXACT_NAMES:
        return True
    return Path(name).suffix.lower() in _ALLOWED_PACKAGED_EXTENSIONS


def _assert_no_nested_git_markers(
    root: Path,
    *,
    subdirs: tuple[str, ...] | None = _PACKAGED_SOURCE_SUBDIRS,
    exact_files: tuple[str, ...] = (),
    allow_root_dot_git: bool = True,
) -> None:
    if not allow_root_dot_git and _is_real_dir_nofollow(root):
        with os.scandir(root) as root_it:
            for r_entry in root_it:
                if _is_dot_git_alias(r_entry.name):
                    raise ValueError(
                        'Nested Git repository or submodule inside plugin source is not supported: ' + r_entry.path
                    )
    effective_exact_files = (*exact_files, '.claude-plugin/plugin.json') if subdirs else exact_files
    for ef in effective_exact_files:
        ef_parts = [seg for seg in ef.split('/') if seg and seg not in {'.', '..'}]
        cur_ef = root
        for seg in ef_parts[:-1]:
            cur_ef = cur_ef / seg
            if not _lexists(cur_ef) or _is_reparse_or_symlink(cur_ef) or not _is_real_dir_nofollow(cur_ef):
                break
            with os.scandir(cur_ef) as ef_it:
                for ef_entry in ef_it:
                    if _is_dot_git_alias(ef_entry.name):
                        raise ValueError(
                            'Nested Git repository or submodule inside plugin source is not supported: ' + ef_entry.path
                        )
    scan_dirs: list[Path] = []
    if subdirs is None:
        scan_dirs.append(root)
    else:
        for folder in subdirs:
            fp_dir = root / folder
            if _lexists(fp_dir) and _is_real_dir_nofollow(fp_dir):
                scan_dirs.append(fp_dir)
    for fp_dir in scan_dirs:
        stack = [fp_dir]
        while stack:
            cur_dir = stack.pop()
            if _is_reparse_or_symlink(cur_dir):
                continue
            with os.scandir(cur_dir) as it:
                entries = list(it)
            for entry in entries:
                if _is_dot_git_alias(entry.name):
                    if subdirs is None and allow_root_dot_git and _same_fs_entry(cur_dir, root):
                        continue
                    raise ValueError('Nested Git repository or submodule inside plugin source is not supported: ' + entry.path)
                ep = Path(entry.path)
                rel = ep.relative_to(root)
                if entry.is_dir(follow_symlinks=False) and not entry.is_symlink() and not _is_reparse_or_symlink(ep):
                    if subdirs is None or _is_allowed_packaged_dir_rel(rel):
                        stack.append(ep)


def _locate_verified_git_checkout(source: Path) -> tuple[Path, Path, Path] | None:
    src_anchored = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(source).resolve(strict=False))
    nearest: tuple[Path, Path, Path] | None = None
    for anc in (src_anchored, *src_anchored.parents):
        dot_git = anc / '.git'
        if _lexists(dot_git):
            if _path_has_win_unc_reparse_target(dot_git):
                raise ValueError('Git checkout marker points to Windows UNC/device path: ' + str(dot_git))
            discovered_gds, active_gd, common_dir = _inspect_dot_git_details(anc, strict=True)
            if (
                not discovered_gds
                or active_gd is None
                or common_dir is None
                or not _is_real_dir_nofollow(active_gd)
                or not _is_real_dir_nofollow(common_dir)
            ):
                raise ValueError('Malformed or unsafe .git marker in checkout ancestor: ' + str(dot_git))
            if nearest is None:
                nearest = (anc, active_gd, common_dir)
        if anc.parent == anc:
            break
    return nearest


def _parse_git_ewah_bitmap_header(buf: bytes, offset: int, limit: int) -> tuple[int, int]:
    import struct

    if offset + 8 > limit:
        raise ValueError('Truncated EWAH bitmap header in Git split-index link extension')
    bit_size, word_cnt = struct.unpack_from('>II', buf, offset)
    pos_e = offset + 8
    words_bytes = word_cnt * 8
    if word_cnt == 0 or pos_e + words_bytes + 4 > limit:
        raise ValueError('Invalid or truncated EWAH word buffer in Git split-index link extension')
    rlw_offset = struct.unpack_from('>I', buf, pos_e + words_bytes)[0]
    if rlw_offset >= word_cnt:
        raise ValueError('Out-of-bounds EWAH RLW offset in Git split-index link extension')
    return bit_size, pos_e + words_bytes + 4


def _extract_split_index_shared_oid(
    index_bytes: bytes,
    *,
    is_sha256: bool,
    max_expanded_path_bytes: int = 128 * 1024 * 1024,
    max_single_path_bytes: int = 32768,
    _return_stats: bool = False,
):
    import struct

    hash_len = 32 if is_sha256 else 20
    if len(index_bytes) < 12 + hash_len or index_bytes[:4] != b'DIRC':
        raise ValueError('Malformed Git index header')
    version, num_entries = struct.unpack_from('>II', index_bytes, 4)
    if version not in {2, 3, 4}:
        raise ValueError(f'Unsupported Git index version: {version}')
    if num_entries > 1_000_000:
        raise ValueError('Git index entry count exceeds safety limit')
    end_limit = len(index_bytes) - hash_len
    pos = 12
    total_expanded_bytes = 0
    prev_path_len = 0
    saw_empty_entry_name = False
    for _ in range(num_entries):
        if pos + 40 + hash_len + 2 > end_limit:
            raise ValueError('Truncated Git index entry')
        flags = struct.unpack_from('>H', index_bytes, pos + 40 + hash_len)[0]
        if version == 2 and bool(flags & 0x4000):
            raise ValueError('Invalid CE_EXTENDED (0x4000) flag in Git index v2 entry')
        has_extended = (version >= 3) and bool(flags & 0x4000)
        hdr_len = 40 + hash_len + (4 if has_extended else 2)
        if pos + hdr_len > end_limit:
            raise ValueError('Truncated Git index extended entry')
        decl_name_len = flags & 0x0FFF
        if version < 4:
            name_start = pos + hdr_len
            if decl_name_len < 0x0FFF:
                nul_pos = name_start + decl_name_len
                if nul_pos >= end_limit or index_bytes[nul_pos] != 0:
                    raise ValueError('Corrupt or unterminated pathname in Git index entry')
                if b'\x00' in index_bytes[name_start:nul_pos]:
                    raise ValueError('Premature NUL inside declared Git index pathname length')
            else:
                nul_pos = index_bytes.find(b'\x00', name_start, end_limit)
                if nul_pos < 0 or (nul_pos - name_start) < 0x0FFF:
                    raise ValueError('Invalid or unterminated long pathname in Git index entry')
            cur_path_len = nul_pos - name_start
            if cur_path_len == 0:
                saw_empty_entry_name = True
            elif cur_path_len > max_single_path_bytes:
                raise ValueError('Git index pathname length exceeds safety limit')
            total_expanded_bytes += cur_path_len
            if total_expanded_bytes > max_expanded_path_bytes:
                raise ValueError('Expanded Git index pathname footprint exceeds memory safety budget')
            entry_len = ((nul_pos - pos) + 8) & ~7
            if pos + entry_len > end_limit:
                raise ValueError('Truncated Git index entry padding')
            if any(index_bytes[nul_pos + 1 : pos + entry_len]):
                raise ValueError('Non-NUL padding bytes in Git index entry')
            pos += entry_len
        else:
            vpos = pos + hdr_len
            if vpos >= end_limit:
                raise ValueError('Truncated Git v4 index varint')
            b0 = index_bytes[vpos]
            vpos += 1
            strip_len = b0 & 0x7F
            varint_bytes = 1
            while b0 & 0x80:
                varint_bytes += 1
                if varint_bytes > 10 or vpos >= end_limit:
                    raise ValueError('Invalid or truncated Git v4 index varint continuation')
                b0 = index_bytes[vpos]
                vpos += 1
                strip_len = ((strip_len + 1) << 7) | (b0 & 0x7F)
            if strip_len > prev_path_len:
                raise ValueError('Corrupt Git v4 index prefix-compression strip length exceeds previous pathname')
            nul_pos = index_bytes.find(b'\x00', vpos, end_limit)
            if nul_pos < 0:
                raise ValueError('Unterminated pathname suffix in Git v4 index entry')
            suffix_len = nul_pos - vpos
            cur_path_len = (prev_path_len - strip_len) + suffix_len
            if decl_name_len < 0x0FFF:
                if cur_path_len != decl_name_len:
                    raise ValueError('Corrupt Git v4 index entry declared pathname length mismatch')
            elif cur_path_len < 0x0FFF:
                raise ValueError('Invalid long-name flag in Git v4 index entry')
            if cur_path_len == 0:
                saw_empty_entry_name = True
            elif cur_path_len > max_single_path_bytes:
                raise ValueError('Reconstructed Git v4 index pathname length exceeds safety limit')
            total_expanded_bytes += cur_path_len
            if total_expanded_bytes > max_expanded_path_bytes:
                raise ValueError('Expanded Git v4 index pathname footprint exceeds memory safety budget')
            prev_path_len = cur_path_len
            pos = nul_pos + 1

    shared_oid_hex: str | None = None
    replace_bitmap_bits = 0
    while pos < end_limit:
        if pos + 8 > end_limit:
            raise ValueError('Truncated Git index extension header')
        ext_sig = index_bytes[pos : pos + 4]
        ext_size = struct.unpack_from('>I', index_bytes, pos + 4)[0]
        pos += 8
        if pos + ext_size > end_limit:
            raise ValueError('Truncated Git index extension payload')
        if ext_sig == b'link':
            if ext_size < hash_len:
                raise ValueError('Malformed Git split-index link extension')
            raw_shared_oid = index_bytes[pos : pos + hash_len]
            _, after_del = _parse_git_ewah_bitmap_header(index_bytes, pos + hash_len, pos + ext_size)
            rep_bits, after_rep = _parse_git_ewah_bitmap_header(index_bytes, after_del, pos + ext_size)
            if after_rep != pos + ext_size:
                raise ValueError('Malformed trailing bytes in Git split-index link extension')
            replace_bitmap_bits = rep_bits
            if any(raw_shared_oid):
                shared_oid_hex = raw_shared_oid.hex()
        pos += ext_size
    if saw_empty_entry_name and (shared_oid_hex is None or replace_bitmap_bits == 0):
        raise ValueError('Empty pathname entry is invalid without an active split-index replacement bitmap')
    expected_digest = (hashlib.sha256 if is_sha256 else hashlib.sha1)(index_bytes[:end_limit]).digest()
    if index_bytes[end_limit:] != expected_digest:
        raise ValueError('Corrupt Git index trailing checksum')
    if _return_stats:
        return shared_oid_hex, total_expanded_bytes
    return shared_oid_hex


def _discover_git_tracked_source_relpaths(
    source: Path,
    *,
    subdirs: tuple[str, ...] | None = _PACKAGED_SOURCE_SUBDIRS,
    exact_files: tuple[str, ...] = (),
    allow_root_dot_git: bool = True,
) -> frozenset[str] | None:
    src_checked = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(source).resolve(strict=True))
    _assert_no_nested_git_markers(
        src_checked,
        subdirs=subdirs,
        exact_files=exact_files,
        allow_root_dot_git=allow_root_dot_git,
    )
    located = _locate_verified_git_checkout(src_checked)
    if located is None:
        return None
    checkout_root_raw, active_git_dir, common_dir = located
    checkout_root = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(checkout_root_raw).resolve(strict=True))

    same_git_and_common = _same_fs_entry(active_git_dir, common_dir)
    raw_wts_active, sha256_active, wt_cfg_active = _parse_git_config_core_and_format(active_git_dir, strict=True)
    raw_wts_common, sha256_common, wt_cfg_common = (
        ([], False, False)
        if same_git_and_common
        else _parse_git_config_core_and_format(common_dir, strict=True)
    )
    raw_wts_wtcfg: list[str] = []
    if (wt_cfg_active or wt_cfg_common) and _lexists(active_git_dir / 'config.worktree'):
        raw_wts_wtcfg, _, _ = _parse_git_config_core_and_format(
            active_git_dir,
            strict=True,
            cfg_filename='config.worktree',
        )
    is_sha256 = sha256_active or sha256_common
    for wt_val in (*raw_wts_active, *raw_wts_wtcfg):
        wt_targets = _resolve_local_git_pointer_targets(active_git_dir, wt_val)
        if not wt_targets or not _same_fs_entry(wt_targets[-1], checkout_root):
            raise ValueError('Conflicting or unsafe core.worktree in Git configuration')

    has_linked_backptr = False
    if not same_git_and_common and _lexists(active_git_dir / 'gitdir'):
        raw_backptr_bytes = _read_git_metadata_file_local(active_git_dir / 'gitdir')
        raw_backptr = (
            _decode_git_metadata_line(raw_backptr_bytes, strip_gitdir_prefix=False)
            if raw_backptr_bytes is not None
            else None
        )
        bp_targets = _resolve_local_git_pointer_targets(active_git_dir, raw_backptr) if raw_backptr else []
        bp_leaf = bp_targets[-1] if bp_targets else None
        bp_name_ok = bp_leaf is not None and (
            bp_leaf.name == '.git' or (os.name == 'nt' and bp_leaf.name.lower() == '.git')
        )
        if (
            bp_leaf is None
            or not bp_name_ok
            or not _same_fs_entry(bp_leaf, checkout_root / '.git')
            or not _same_fs_entry(bp_leaf.parent, checkout_root)
        ):
            raise ValueError('Conflicting or unsafe linked worktree gitdir back-pointer')
        has_linked_backptr = True

    for wt_val in raw_wts_common:
        wt_targets = _resolve_local_git_pointer_targets(common_dir, wt_val)
        if not wt_targets:
            raise ValueError('Unsafe nonlocal core.worktree in common Git configuration')
        if (same_git_and_common or (not has_linked_backptr and not raw_wts_active and not raw_wts_wtcfg)) and not _same_fs_entry(
            wt_targets[-1], checkout_root
        ):
            raise ValueError('Conflicting core.worktree in common Git configuration')

    if not (src_checked == checkout_root or src_checked.is_relative_to(checkout_root)):
        raise ValueError('Plugin source directory is outside resolved Git worktree root')
    prefix_parts = src_checked.relative_to(checkout_root).parts
    raw_prefix_modes = [_query_dir_ci_mode(checkout_root.joinpath(*prefix_parts[:i])) for i in range(len(prefix_parts))]
    prefix_modes = [
        ('darwin_sensitive_nfc' if (sys.platform == 'darwin' and m == 'sensitive') else m)
        for m in raw_prefix_modes
    ]
    any_ci_prefix_anc = any(m != 'sensitive' for m in prefix_modes)
    prefix_keys = [_fs_ci_segment_key(s, m) for s, m in zip(prefix_parts, prefix_modes)]

    max_total_index_bytes = 64 * 1024 * 1024
    index_path = active_git_dir / 'index'
    if not _lexists(index_path):
        return frozenset()
    index_bytes = _read_regular_file_nofollow(index_path, max_bytes=max_total_index_bytes)
    remaining_budget = max_total_index_bytes - len(index_bytes)

    max_expanded_index_paths_budget = 128 * 1024 * 1024
    shared_indexes: dict[str, bytes] = {}
    shared_oid_hex, idx_expanded_bytes = _extract_split_index_shared_oid(
        index_bytes,
        is_sha256=is_sha256,
        max_expanded_path_bytes=max_expanded_index_paths_budget,
        _return_stats=True,
    )
    if shared_oid_hex is not None:
        si_name = f'sharedindex.{shared_oid_hex}'
        for meta_dir in ((active_git_dir,) if same_git_and_common else (active_git_dir, common_dir)):
            cand_si = meta_dir / si_name
            if not _lexists(cand_si):
                continue
            if _is_reparse_or_symlink(cand_si) or not _is_regular_file_nofollow(cand_si):
                raise ValueError(f'Unsafe sharedindex file in Git directory: {cand_si}')
            if remaining_budget <= 0:
                raise ValueError('Aggregate Git index + active sharedindex size exceeds 64 MiB limit')
            si_raw = _read_regular_file_nofollow(cand_si, max_bytes=remaining_budget)
            remaining_budget -= len(si_raw)
            si_nested_oid, _ = _extract_split_index_shared_oid(
                si_raw,
                is_sha256=is_sha256,
                max_expanded_path_bytes=max_expanded_index_paths_budget - idx_expanded_bytes,
                _return_stats=True,
            )
            if si_nested_oid is not None:
                raise ValueError('Nested split-index link extension inside sharedindex is rejected')
            shared_indexes[si_name] = si_raw
            break
        if si_name not in shared_indexes:
            raise ValueError(f'Missing referenced Git split-index base file: {si_name}')

    git_argv = _resolve_trusted_codex_argv(source=src_checked, requested_name='git')
    if not git_argv:
        raise RuntimeError('Trusted external git executable is required to verify tracked files in a Git checkout')

    tmp_base = _select_external_temp_base(src_checked)
    with _private_temp_dir(prefix='smard-git-idx-', dir_path=tmp_base) as tmp_str:
        tmp_dir = Path(tmp_str)
        sb_git = tmp_dir / 'isolated.git'
        sb_work = tmp_dir / 'empty_work'
        sb_global_cfg = tmp_dir / 'empty.gitconfig'
        _mkdirs_with_mode_nofollow(sb_git / 'objects', 0o700)
        _mkdirs_with_mode_nofollow(sb_git / 'refs' / 'heads', 0o700)
        _mkdirs_with_mode_nofollow(sb_work, 0o700)
        _write_new_staged_file_nofollow(sb_global_cfg, b'', 0o600)
        _write_new_staged_file_nofollow(sb_git / 'HEAD', b'ref: refs/heads/main\n', 0o600)
        if is_sha256:
            _write_new_staged_file_nofollow(
                sb_git / 'config',
                b'[core]\n\trepositoryformatversion = 1\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n',
                0o600,
            )
        else:
            _write_new_staged_file_nofollow(
                sb_git / 'config',
                b'[core]\n\trepositoryformatversion = 0\n\tbare = false\n',
                0o600,
            )
        _write_new_staged_file_nofollow(sb_git / 'index', index_bytes, 0o600)
        for si_name, si_bytes in shared_indexes.items():
            _write_new_staged_file_nofollow(sb_git / si_name, si_bytes, 0o600)

        env = _build_minimal_codex_env(src_checked)
        env['GIT_CONFIG_NOSYSTEM'] = '1'
        env['GIT_CONFIG_GLOBAL'] = str(sb_global_cfg)
        env['GIT_ATTR_NOSYSTEM'] = '1'
        env['HOME'] = str(tmp_dir)
        if os.name == 'nt':
            env['USERPROFILE'] = str(tmp_dir)

        base_ls_cmd = [
            *git_argv,
            '--no-optional-locks',
            '-c',
            'core.fsmonitor=false',
            '-c',
            'core.quotePath=false',
            '-c',
            'core.precomposeUnicode=false',
            '--git-dir',
            str(sb_git),
            '--work-tree',
            str(sb_work),
            'ls-files',
            '-z',
            '--cached',
            '-s',
        ]
        no_win_flag = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0
        allowed_top = None if subdirs is None else (set(subdirs) | ({'.claude-plugin'} if subdirs else set()))
        exact_set = set(exact_files)
        exact_nfc_set = {unicodedata.normalize('NFC', x) for x in exact_files}
        implicit_exact_for_prefixes = (*exact_files, '.claude-plugin/plugin.json') if subdirs else exact_files
        exact_ci_set = {unicodedata.normalize('NFC', x).casefold() for x in implicit_exact_for_prefixes}
        exact_dir_prefixes = {
            '/'.join(x.split('/')[:depth])
            for x in implicit_exact_for_prefixes
            for depth in range(1, len(x.split('/')))
        }
        exact_dir_prefixes_nfc = {unicodedata.normalize('NFC', p) for p in exact_dir_prefixes}
        exact_dir_prefixes_ci = {unicodedata.normalize('NFC', p).casefold() for p in exact_dir_prefixes}
        prefix_utf8 = tuple(
            (os.fsencode(p) if os.name != 'nt' else p.encode('utf-8'))
            for p in prefix_parts
        )
        verified_prefixes: dict[tuple[bytes, ...], bool] = {}
        matched_source_prefix: tuple[bytes, ...] | None = None
        tracked: set[str] = set()
        tracked_by_ci: dict[str, str] = {}
        tracked_dirs_ci: dict[str, str] = {}
        max_record_bytes = 65536
        max_matched_entries = 100000

        def _consume_stage_record(raw_item: bytes) -> None:
            nonlocal matched_source_prefix
            if not raw_item:
                return
            if b'\t' not in raw_item:
                raise ValueError('Malformed git ls-files --stage record')
            raw_meta, raw_path = raw_item.split(b'\t', 1)
            meta_parts = raw_meta.decode('ascii', errors='replace').split()
            if len(meta_parts) < 3:
                raise ValueError('Malformed git ls-files --stage metadata')
            mode_str, _oid, stage_str = meta_parts[0], meta_parts[1], meta_parts[2]
            is_sparse_dir_entry = mode_str == '040000' or raw_path.endswith(b'/')
            path_body = raw_path[:-1] if (is_sparse_dir_entry and raw_path.endswith(b'/')) else raw_path
            if not path_body or path_body.startswith(b'/') or path_body.endswith(b'/') or b'//' in path_body:
                raise ValueError('Malformed pathname in git ls-files --stage record')
            raw_parts = path_body.split(b'/')
            if any(seg in {b'', b'.', b'..'} for seg in raw_parts):
                raise ValueError('Malformed pathname segment in git ls-files --stage record')
            if is_sparse_dir_entry and len(raw_parts) <= len(prefix_utf8):
                cand_raw_slice = tuple(raw_parts)
                matches_sparse_anc = cand_raw_slice == prefix_utf8[: len(cand_raw_slice)]
                if not matches_sparse_anc and any_ci_prefix_anc:
                    try:
                        dec_slice = [
                            (os.fsdecode(b) if os.name != 'nt' else b.decode('utf-8', errors='strict'))
                            for b in cand_raw_slice
                        ]
                    except UnicodeDecodeError:
                        dec_slice = []
                    if dec_slice and [
                        _fs_ci_segment_key(s, m)
                        for s, m in zip(dec_slice, prefix_modes[: len(dec_slice)])
                    ] == prefix_keys[: len(dec_slice)]:
                        matches_sparse_anc = _same_fs_entry(
                            checkout_root.joinpath(*dec_slice),
                            checkout_root.joinpath(*prefix_parts[: len(dec_slice)]),
                        )
                if matches_sparse_anc:
                    raise ValueError('Unexpanded sparse Git index covers plugin source directory')
                return
            if len(raw_parts) <= len(prefix_utf8):
                return
            cand_raw_prefix = tuple(raw_parts[: len(prefix_utf8)])
            if cand_raw_prefix == prefix_utf8:
                is_prefix_match = True
            elif not any_ci_prefix_anc:
                return
            elif cand_raw_prefix in verified_prefixes:
                is_prefix_match = verified_prefixes[cand_raw_prefix]
            else:
                try:
                    dec_pref = [
                        (os.fsdecode(b) if os.name != 'nt' else b.decode('utf-8', errors='strict'))
                        for b in cand_raw_prefix
                    ]
                except UnicodeDecodeError:
                    return
                if (
                    not dec_pref
                    or len(dec_pref) != len(prefix_keys)
                    or [_fs_ci_segment_key(s, m) for s, m in zip(dec_pref, prefix_modes)] != prefix_keys
                ):
                    return
                is_prefix_match = _same_fs_entry(checkout_root.joinpath(*dec_pref), src_checked)
                if len(verified_prefixes) < 64:
                    verified_prefixes[cand_raw_prefix] = is_prefix_match
            if not is_prefix_match:
                return
            if matched_source_prefix is None:
                matched_source_prefix = cand_raw_prefix
            elif cand_raw_prefix != matched_source_prefix:
                raise ValueError(
                    'Case-colliding or normalization-colliding plugin source directory prefixes in Git index'
                )
            raw_sub_parts = raw_parts[len(prefix_utf8) :]
            if not raw_sub_parts:
                return
            if allowed_top is not None:
                try:
                    first_seg = raw_sub_parts[0].decode('utf-8', errors='strict')
                except UnicodeDecodeError:
                    first_seg = ''
                if first_seg not in allowed_top:
                    if first_seg and unicodedata.normalize('NFC', first_seg).casefold() in {
                        unicodedata.normalize('NFC', a).casefold() for a in allowed_top
                    }:
                        raise ValueError(
                            f'Packaged plugin section has non-canonical directory casing in Git index: {ascii(first_seg)}'
                        )
                    try:
                        cand_exact = b'/'.join(raw_sub_parts).decode('utf-8', errors='strict')
                    except UnicodeDecodeError:
                        return
                    is_exact_or_sparse_prefix = (
                        cand_exact in exact_set
                        or (is_sparse_dir_entry and cand_exact in exact_dir_prefixes)
                    )
                    if not is_exact_or_sparse_prefix:
                        matched_darwin = False
                        if sys.platform == 'darwin':
                            cand_nfc = unicodedata.normalize('NFC', cand_exact)
                            matches_darwin_exact = cand_nfc in exact_nfc_set
                            matches_darwin_sparse_prefix = is_sparse_dir_entry and cand_nfc in exact_dir_prefixes_nfc
                            matched_darwin = matches_darwin_exact or matches_darwin_sparse_prefix
                        if not matched_darwin:
                            cand_exact_ci = unicodedata.normalize('NFC', cand_exact).casefold()
                            if (not is_sparse_dir_entry and cand_exact_ci in exact_ci_set) or (
                                is_sparse_dir_entry and cand_exact_ci in exact_dir_prefixes_ci
                            ):
                                raise ValueError(
                                    f'Queried canonical path has non-canonical or colliding casing in Git index: {ascii(cand_exact)}'
                                )
                            return
            try:
                sub_parts_decoded = [b.decode('utf-8', errors='strict') for b in raw_sub_parts]
            except UnicodeDecodeError:
                # Skip excluded directories (such as `skills/.notes/...`) before rejecting non-UTF-8 plugin entries.
                sub_parts_surr = [b.decode('utf-8', errors='surrogateescape') for b in raw_sub_parts]
                cand_rel_surr = Path(*sub_parts_surr)
                surr_dir_parts = sub_parts_surr if is_sparse_dir_entry else sub_parts_surr[:-1]
                if subdirs is None:
                    parent_check = Path('method', 'docs', 'production-workflow', *surr_dir_parts)
                    if not _is_allowed_packaged_dir_rel(parent_check):
                        return
                    if mode_str in {'100644', '100755'} and not _is_allowed_packaged_file_rel(
                        Path('method', 'docs', 'production-workflow', *sub_parts_surr)
                    ):
                        return
                elif '/'.join(sub_parts_surr) != '.claude-plugin/plugin.json' and '/'.join(sub_parts_surr) not in exact_set:
                    if surr_dir_parts and not _is_allowed_packaged_dir_rel(Path(*surr_dir_parts)):
                        return
                    if mode_str in {'100644', '100755'} and not _is_allowed_packaged_file_rel(cand_rel_surr):
                        return
                raise ValueError('Invalid UTF-8 filename encoding in plugin Git index entry') from None
            rel_str = '/'.join(sub_parts_decoded)
            matches_exact = (
                rel_str in exact_set
                or (is_sparse_dir_entry and rel_str in exact_dir_prefixes)
                or (
                    sys.platform == 'darwin'
                    and (
                        unicodedata.normalize('NFC', rel_str) in exact_nfc_set
                        or (is_sparse_dir_entry and unicodedata.normalize('NFC', rel_str) in exact_dir_prefixes_nfc)
                    )
                )
            )
            dec_dir_parts = sub_parts_decoded if is_sparse_dir_entry else sub_parts_decoded[:-1]
            if subdirs is None:
                if not _is_allowed_packaged_dir_rel(Path('method', 'docs', 'production-workflow', *dec_dir_parts)):
                    return
            elif rel_str != '.claude-plugin/plugin.json' and not matches_exact:
                if dec_dir_parts and not _is_allowed_packaged_dir_rel(Path(*dec_dir_parts)):
                    return
            if len(raw_sub_parts) > 32:
                raise ValueError(f'Excessive directory nesting depth in plugin Git index entry: {ascii(rel_str)}')
            if stage_str != '0':
                raise ValueError(f'Unmerged Git index conflict entry in plugin source: {ascii(rel_str)}')
            if is_sparse_dir_entry:
                raise ValueError(f'Unexpanded sparse Git index directory inside plugin source: {ascii(rel_str)}')
            if mode_str == '160000':
                raise ValueError(f'Git submodule entry inside plugin source is not supported: {ascii(rel_str)}')
            if mode_str == '120000':
                raise ValueError(f'Tracked Git symlink entry inside plugin source is rejected: {ascii(rel_str)}')
            if mode_str not in {'100644', '100755'}:
                raise ValueError(f'Unsupported Git index entry mode {ascii(mode_str)} in plugin source: {ascii(rel_str)}')
            if subdirs is None:
                if not _is_allowed_packaged_file_rel(Path('method', 'docs', 'production-workflow', *sub_parts_decoded)):
                    return
            elif rel_str != '.claude-plugin/plugin.json' and not matches_exact:
                if not _is_allowed_packaged_file_rel(Path(*sub_parts_decoded)):
                    return
            _assert_posix_utf8_fs_roundtrip(rel_str)
            _register_case_safe_path(rel_str, tracked_by_ci, tracked_dirs_ci)
            if rel_str in tracked:
                raise ValueError(f'Duplicate or colliding tracked Git index entry: {ascii(rel_str)}')
            if len(tracked) >= max_matched_entries:
                raise ValueError('Matched plugin Git index entries exceed safety limit')
            tracked.add(rel_str)

        def _run_streaming_ls(cmd_argv: list[str]) -> tuple[int, bool]:
            saw_bytes = False
            proc = subprocess.Popen(
                cmd_argv,
                cwd=str(sb_work),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                shell=False,
                env=env,
                creationflags=no_win_flag,
                start_new_session=(os.name != 'nt'),
            )
            win_job = None
            if os.name == 'nt':
                with contextlib.suppress(Exception):
                    from ctypes import wintypes

                    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
                    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
                    k32.CreateJobObjectW.restype = wintypes.HANDLE
                    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
                    k32.AssignProcessToJobObject.restype = wintypes.BOOL
                    jh = k32.CreateJobObjectW(None, None)
                    ph = getattr(proc, '_handle', None)
                    if jh and ph and k32.AssignProcessToJobObject(jh, wintypes.HANDLE(int(ph))):
                        win_job = (k32, jh)
                    elif jh:
                        k32.CloseHandle(jh)

            def _terminate_tree() -> None:
                if win_job is not None:
                    k32_mod, jh_val = win_job
                    with contextlib.suppress(Exception):
                        k32_mod.TerminateJobObject(jh_val, 1)
                if os.name != 'nt':
                    with contextlib.suppress(OSError, ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGKILL)
                with contextlib.suppress(OSError):
                    proc.kill()

            chunk_q: queue.Queue[bytes | BaseException | None] = queue.Queue(maxsize=8)
            stop_reader = threading.Event()
            raw_out = proc.stdout

            def _stdout_reader() -> None:
                assert raw_out is not None
                try:
                    while not stop_reader.is_set():
                        data = raw_out.read(65536)
                        if not data:
                            while not stop_reader.is_set():
                                try:
                                    chunk_q.put(None, timeout=0.1)
                                    return
                                except queue.Full:
                                    continue
                            return
                        while not stop_reader.is_set():
                            try:
                                chunk_q.put(data, timeout=0.1)
                                break
                            except queue.Full:
                                continue
                except BaseException as read_exc:
                    while not stop_reader.is_set():
                        try:
                            chunk_q.put(read_exc, timeout=0.1)
                            break
                        except queue.Full:
                            continue
                finally:
                    if stop_reader.is_set():
                        with contextlib.suppress(OSError, ValueError):
                            raw_out.close()

            reader_t = threading.Thread(target=_stdout_reader, daemon=True)
            reader_t.start()
            deadline = time.monotonic() + 15.0
            timed_out = False
            remainder = bytearray()
            rc = -1
            try:
                while True:
                    rem_s = deadline - time.monotonic()
                    if rem_s <= 0:
                        timed_out = True
                        _terminate_tree()
                        break
                    try:
                        item = chunk_q.get(timeout=min(0.25, rem_s))
                    except queue.Empty:
                        continue
                    if item is None:
                        break
                    if isinstance(item, BaseException):
                        raise item
                    chunk = item
                    saw_bytes = True
                    start_idx = 0
                    while True:
                        nul_idx = chunk.find(b'\x00', start_idx)
                        if nul_idx < 0:
                            tail = chunk[start_idx:]
                            if len(remainder) + len(tail) > max_record_bytes:
                                raise ValueError('Oversized git ls-files record exceeds 64 KiB limit')
                            remainder.extend(tail)
                            break
                        piece = chunk[start_idx:nul_idx]
                        if remainder:
                            if len(remainder) + len(piece) > max_record_bytes:
                                raise ValueError('Oversized git ls-files record exceeds 64 KiB limit')
                            remainder.extend(piece)
                            rec_bytes = bytes(remainder)
                            remainder.clear()
                        else:
                            if len(piece) > max_record_bytes:
                                raise ValueError('Oversized git ls-files record exceeds 64 KiB limit')
                            rec_bytes = piece
                        _consume_stage_record(rec_bytes)
                        start_idx = nul_idx + 1
                if not timed_out:
                    rem_wait = max(0.05, deadline - time.monotonic())
                    try:
                        rc = proc.wait(timeout=rem_wait)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        _terminate_tree()
                    else:
                        if rc == 0 and remainder:
                            raise ValueError('Unterminated git ls-files -z record at EOF')
                        remainder.clear()
            finally:
                stop_reader.set()
                if proc.poll() is None:
                    _terminate_tree()
                    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                        proc.wait(timeout=1.0)
                reader_t.join(timeout=0.2)
                if not reader_t.is_alive() and raw_out is not None:
                    with contextlib.suppress(OSError, ValueError):
                        raw_out.close()
                if win_job is not None:
                    with contextlib.suppress(Exception):
                        win_job[0].CloseHandle(win_job[1])
            if timed_out:
                raise ValueError('Timed out enumerating tracked Git index entries for plugin source directory')
            return rc, saw_bytes

        rc, saw_any = _run_streaming_ls([*base_ls_cmd, '--sparse'])
        if rc == 129 and not saw_any:
            tracked.clear()
            tracked_by_ci.clear()
            tracked_dirs_ci.clear()
            verified_prefixes = {prefix_utf8: True}
            rc, _ = _run_streaming_ls(base_ls_cmd)
        if rc != 0:
            raise ValueError('Unable to enumerate tracked Git index entries for plugin source directory')
    return frozenset(tracked)


def _collect_packaged_source_relpaths(
    root: Path,
    tracked_relpaths: frozenset[str] | None = None,
    *,
    subdirs: tuple[str, ...] = _PACKAGED_SOURCE_SUBDIRS,
) -> list[Path]:
    _assert_no_symlink_ancestors(root)
    if not _is_real_dir_nofollow(root):
        raise ValueError('Plugin source root is not a regular directory: ' + str(root))

    collected: list[Path] = []
    allowed_roots = set(subdirs)
    if tracked_relpaths is not None:
        dir_cache: dict[Path, tuple[dict[str, os.DirEntry], list[os.DirEntry]]] = {}
        tracked_files_ci: dict[str, str] = {}
        tracked_dirs_ci_local: dict[str, str] = {}
        for rel_str in sorted(tracked_relpaths):
            parts = [seg for seg in rel_str.split('/') if seg]
            if not parts or any(seg in {'.', '..'} for seg in parts):
                continue
            if parts[0] not in allowed_roots:
                continue
            rel_cand = Path(*parts)
            if not _is_allowed_packaged_file_rel(rel_cand):
                continue
            resolved_rel = _resolve_exact_case_regular_relpath_nofollow(root, rel_str, _dir_cache=dir_cache)
            if resolved_rel is None:
                raise ValueError(f'Tracked plugin file missing, symlinked, or case-mismatched in working tree: {rel_str}')
            _register_case_safe_path(resolved_rel.as_posix(), tracked_files_ci, tracked_dirs_ci_local)
            collected.append(resolved_rel)
        return sorted(collected)

    with os.scandir(root) as root_it:
        root_entries_by_name = {e.name: e for e in root_it}
    root_entries_ci: dict[str, list[str]] = {}
    for e_name in root_entries_by_name:
        root_entries_ci.setdefault(unicodedata.normalize('NFC', e_name).casefold(), []).append(e_name)

    seen_src_files_ci: dict[str, str] = {}
    seen_src_dirs_ci: dict[str, str] = {}
    for folder in subdirs:
        ci_matches = sorted(root_entries_ci.get(unicodedata.normalize('NFC', folder).casefold(), ()))
        if not ci_matches:
            continue
        if len(ci_matches) > 1 or ci_matches[0] != folder:
            bad_match = next((m for m in ci_matches if m != folder), ci_matches[0])
            raise ValueError(
                f'Packaged plugin section has non-canonical or colliding directory casing: expected only {folder!r}, found {bad_match!r}'
            )
        fp_dir = Path(root_entries_by_name[folder].path)
        if _is_reparse_or_symlink(fp_dir) or not _is_real_dir_nofollow(fp_dir):
            raise ValueError('Packaged plugin section must be a regular non-symlink directory: ' + str(fp_dir))
        seen_src_dirs_ci[unicodedata.normalize('NFC', folder).casefold()] = folder
        stack: list[Path] = [fp_dir]
        while stack:
            cur_dir = stack.pop()
            if _is_reparse_or_symlink(cur_dir):
                raise ValueError('Symlink directory in source: ' + str(cur_dir))
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
            child_dirs: list[Path] = []
            for entry in entries:
                if _is_dot_git_alias(entry.name):
                    raise ValueError('Nested Git metadata inside non-Git plugin source is rejected: ' + entry.path)
                ep = Path(entry.path)
                rel = ep.relative_to(root)
                is_link = entry.is_symlink() or _is_reparse_or_symlink(ep)
                if entry.is_dir(follow_symlinks=False) or (is_link and not _is_allowed_packaged_dir_rel(rel)):
                    if not _is_allowed_packaged_dir_rel(rel):
                        continue
                    if is_link:
                        raise ValueError('Symlink or junction directory in source: ' + str(ep))
                    rel_dir_posix = rel.as_posix()
                    _validate_portable_packaged_rel_posix(rel_dir_posix)
                    dir_ci = unicodedata.normalize('NFC', rel_dir_posix).casefold()
                    if dir_ci in seen_src_files_ci:
                        raise ValueError(f'Source file/directory collision rejected: {seen_src_files_ci[dir_ci]} vs {rel_dir_posix}')
                    if dir_ci in seen_src_dirs_ci and seen_src_dirs_ci[dir_ci] != rel_dir_posix:
                        raise ValueError(f'Source directory casing/Unicode collision rejected: {seen_src_dirs_ci[dir_ci]} vs {rel_dir_posix}')
                    seen_src_dirs_ci[dir_ci] = rel_dir_posix
                    child_dirs.append(ep)
                else:
                    if not _is_allowed_packaged_file_rel(rel):
                        if _is_allowed_packaged_dir_rel(rel.parent) and not _is_excluded_secret_or_vcs_name(entry.name):
                            if is_link:
                                raise ValueError('Symlink or junction in source: ' + str(ep))
                            if not _is_regular_file_nofollow(ep):
                                raise ValueError('Non-regular file in source is rejected: ' + str(ep))
                        continue
                    _register_case_safe_path(rel.as_posix(), seen_src_files_ci, seen_src_dirs_ci)
                    if is_link:
                        raise ValueError('Symlink or junction in source: ' + str(ep))
                    if not _is_regular_file_nofollow(ep):
                        raise ValueError('Non-regular file in source is rejected: ' + str(ep))
                    collected.append(rel)
            for cd in reversed(child_dirs):
                stack.append(cd)
    return sorted(collected)


def _fs_rel_compare_key(rel_posix: str) -> str:
    return unicodedata.normalize('NFC', rel_posix) if sys.platform == 'darwin' else rel_posix


def _is_posix_source_executable(path: Path) -> bool:
    if os.name == 'nt':
        return False
    return bool(stat.S_IMODE(os.lstat(path).st_mode) & 0o100)


def _posix_current_umask() -> int:
    if os.name == 'nt':
        return 0o022
    with contextlib.suppress(OSError, ValueError):
        status_text = Path('/proc/self/status').read_text(encoding='ascii', errors='replace')
        for line in status_text.splitlines():
            if line.startswith('Umask:'):
                return int(line.split(':', 1)[1].strip(), 8) & 0o777
    prev = os.umask(0o077)
    os.umask(prev)
    return prev & 0o777


def _posix_umask_filtered_mode(base_mode: int, cur_umask: int | None = None) -> int:
    mask = ((_posix_current_umask() if cur_umask is None else cur_umask) | 0o022) & 0o077
    return base_mode & ~mask


def _classify_posix_dest_executable(path: Path) -> bool:
    if os.name == 'nt':
        return False
    imode = stat.S_IMODE(os.lstat(path).st_mode)
    if (imode & 0o7000) != 0:
        raise ValueError(f'POSIX setuid/setgid/sticky file mode {oct(imode)} rejected in destination: {path}')
    if (imode & 0o022) != 0 or (imode & 0o400) == 0:
        raise ValueError(f'Unsafe, group/world-writable, or unreadable POSIX file mode {oct(imode)} in destination: {path}')
    if (imode & 0o100) != 0:
        return True
    if (imode & 0o111) != 0:
        raise ValueError(
            f'Inconsistent POSIX execute bits {oct(imode)} without owner execute permission in destination: {path}'
        )
    return False


def _assert_safe_posix_dest_dir_mode(path: Path) -> None:
    if os.name == 'nt':
        return
    imode = stat.S_IMODE(os.lstat(path).st_mode)
    if (imode & 0o6000) != 0:
        raise ValueError(f'POSIX setuid/setgid directory mode {oct(imode)} rejected in destination: {path}')
    if (imode & 0o022) != 0 or (imode & 0o700) != 0o700:
        raise ValueError(f'Unsafe or group/world-writable POSIX directory mode {oct(imode)} in destination: {path}')


def _packaged_subset_digests(root: Path, tracked_relpaths: frozenset[str] | None = None) -> dict[str, bytes]:
    digests: dict[str, bytes] = {}
    manifest_resolved = _resolve_exact_case_regular_relpath_nofollow(root, '.claude-plugin/plugin.json')
    if manifest_resolved is None:
        raise ValueError('Plugin manifest .claude-plugin/plugin.json missing, symlinked, or case-mismatched')
    manifest_p = root / manifest_resolved
    digests['.claude-plugin/plugin.json'] = hashlib.sha256(_read_regular_file_nofollow(manifest_p)).digest()
    for rel in _collect_packaged_source_relpaths(root, tracked_relpaths):
        fp = root / rel
        rel_key = _fs_rel_compare_key(rel.as_posix())
        if rel_key in digests:
            raise ValueError(f'Duplicate packaged path in plugin source tree: {rel_key!r}')
        mode_tag = b''
        if os.name != 'nt':
            mode_tag = b'X:' if _is_posix_source_executable(fp) else b'R:'
        digests[rel_key] = hashlib.sha256(mode_tag + _read_regular_file_nofollow(fp)).digest()
    return digests


def _assert_posix_utf8_fs_roundtrip(text: str) -> None:
    if os.name == 'nt' or text.isascii():
        return
    try:
        fs_bytes = os.fsencode(text)
    except UnicodeEncodeError as exc:
        raise ValueError(
            'UTF-8 POSIX filesystem encoding (e.g. C.UTF-8 or PYTHONUTF8=1) is required for non-ASCII plugin paths'
        ) from exc
    if fs_bytes != text.encode('utf-8', errors='strict'):
        raise ValueError(
            'UTF-8 POSIX filesystem encoding (e.g. C.UTF-8 or PYTHONUTF8=1) is required for non-ASCII plugin paths'
        )


def _resolve_exact_case_regular_relpath_nofollow(
    base_dir: Path,
    rel_posix: str,
    *,
    _dir_cache: dict[Path, tuple[dict[str, os.DirEntry], list[os.DirEntry]]] | None = None,
) -> Path | None:
    if not rel_posix or any(0xD800 <= ord(ch) <= 0xDFFF for ch in rel_posix) or not _is_real_dir_nofollow(base_dir):
        return None
    _assert_posix_utf8_fs_roundtrip(rel_posix)
    parts = [seg for seg in rel_posix.split('/') if seg]
    if not parts:
        return None

    def _get_dir_entries(d: Path) -> tuple[dict[str, os.DirEntry], list[os.DirEntry]]:
        if _dir_cache is not None and d in _dir_cache:
            return _dir_cache[d]
        with os.scandir(d) as it:
            lst = list(it)
        by_name = {e.name: e for e in lst}
        pair = (by_name, lst)
        if _dir_cache is not None:
            _dir_cache[d] = pair
        return pair

    cur = base_dir
    actual_parts: list[str] = []
    for seg in parts[:-1]:
        matched_dir: Path | None = None
        by_name, all_entries = _get_dir_entries(cur)
        exact_entry = by_name.get(seg)
        if exact_entry is not None and (
            os.name == 'nt' or seg.isascii() or os.fsencode(exact_entry.name) == seg.encode('utf-8')
        ):
            if exact_entry.is_symlink():
                return None
            cand = Path(exact_entry.path)
            if not _is_real_dir_nofollow(cand):
                return None
            matched_dir = cand
            actual_parts.append(exact_entry.name)
        elif sys.platform == 'darwin':
            seg_nfc = unicodedata.normalize('NFC', seg)
            nfc_matches = [entry for entry in all_entries if unicodedata.normalize('NFC', entry.name) == seg_nfc]
            if len(nfc_matches) != 1 or nfc_matches[0].is_symlink():
                return None
            cand = Path(nfc_matches[0].path)
            if not _is_real_dir_nofollow(cand) or not _same_fs_entry(cur / seg, cand):
                return None
            matched_dir = cand
            actual_parts.append(nfc_matches[0].name)
        if matched_dir is None:
            return None
        cur = matched_dir
    leaf = parts[-1]
    leaf_by_name, leaf_entries = _get_dir_entries(cur)
    exact_leaf = leaf_by_name.get(leaf)
    if exact_leaf is not None and (
        os.name == 'nt' or leaf.isascii() or os.fsencode(exact_leaf.name) == leaf.encode('utf-8')
    ):
        if exact_leaf.is_symlink() or not _is_regular_file_nofollow(Path(exact_leaf.path)):
            return None
        actual_parts.append(exact_leaf.name)
        return Path(*actual_parts)
    if sys.platform == 'darwin':
        leaf_nfc = unicodedata.normalize('NFC', leaf)
        nfc_leaf = [entry for entry in leaf_entries if unicodedata.normalize('NFC', entry.name) == leaf_nfc]
        if len(nfc_leaf) == 1 and not nfc_leaf[0].is_symlink():
            leaf_cand = Path(nfc_leaf[0].path)
            if _is_regular_file_nofollow(leaf_cand) and _same_fs_entry(cur / leaf, leaf_cand):
                actual_parts.append(nfc_leaf[0].name)
                return Path(*actual_parts)
    return None


def _has_exact_case_regular_relpath_nofollow(base_dir: Path, rel_posix: str) -> bool:
    return _resolve_exact_case_regular_relpath_nofollow(base_dir, rel_posix) is not None


def _snapshot_source_tree(source: Path, temp_dir: Path) -> Path:
    _assert_no_symlink_ancestors(source)
    if not _is_real_dir_nofollow(source):
        raise ValueError('Plugin source must be a regular non-symlink directory: ' + str(source))
    if not _has_exact_case_regular_relpath_nofollow(source, '.claude-plugin/plugin.json'):
        raise ValueError('Plugin manifest .claude-plugin/plugin.json missing, symlinked, or case-mismatched')
    tracked_rels = _discover_git_tracked_source_relpaths(source)
    if tracked_rels is not None and '.claude-plugin/plugin.json' not in tracked_rels:
        raise ValueError('Plugin manifest .claude-plugin/plugin.json must be tracked in Git')
    allowed_rels = _collect_packaged_source_relpaths(source, tracked_rels)
    snap_seen_files_ci: dict[str, str] = {}
    snap_seen_dirs_ci: dict[str, str] = {}
    for rel in allowed_rels:
        _register_case_safe_path(rel.as_posix(), snap_seen_files_ci, snap_seen_dirs_ci)
    snap = temp_dir / 'source-snapshot'
    _mkdirs_with_mode_nofollow(snap / '.claude-plugin', 0o700)
    manifest_disk_rel = _resolve_exact_case_regular_relpath_nofollow(source, '.claude-plugin/plugin.json')
    if manifest_disk_rel is None:
        raise ValueError('Plugin manifest .claude-plugin/plugin.json missing, symlinked, or case-mismatched')
    manifest_bytes = _read_regular_file_nofollow(source / manifest_disk_rel)
    _write_new_staged_file_nofollow(snap / '.claude-plugin' / 'plugin.json', manifest_bytes, 0o644)
    for rel in allowed_rels:
        src_file = source / rel
        dst_file = snap / rel
        _mkdirs_with_mode_nofollow(dst_file.parent, 0o700)
        _write_new_staged_file_nofollow(
            dst_file,
            _read_regular_file_nofollow(src_file),
            0o755 if _is_posix_source_executable(src_file) else 0o644,
        )
    snap_digests = _packaged_subset_digests(snap, tracked_relpaths=None)
    post_tracked_rels = _discover_git_tracked_source_relpaths(source)
    if post_tracked_rels != tracked_rels:
        raise ValueError('Plugin Git index mutated concurrently during snapshot')
    post_source_digests = _packaged_subset_digests(source, tracked_relpaths=post_tracked_rels)
    if snap_digests != post_source_digests:
        raise ValueError('Plugin source tree mutated concurrently during snapshot')

    opt_repo_root = _canonical_smard_repo_root(source)
    sync_script = source.parent / 'sync-method.ps1'
    method_snap = snap / 'method'
    if opt_repo_root is not None:
        repo_root = opt_repo_root
        _assert_no_symlink_ancestors(repo_root)
        if _lexists(sync_script):
            _assert_no_symlink_ancestors(sync_script)
            if not _is_regular_file_nofollow(sync_script):
                raise ValueError('sync-method.ps1 must be a regular non-symlink file')
        if not _is_real_dir_nofollow(method_snap):
            raise ValueError('Bundled method directory is missing from plugin source')
        snap_method_files = [
            sf for sf in _iter_tree_files_nofollow(method_snap, skip_bytecode=True)
            if _is_allowed_packaged_file_rel(Path('method') / sf.relative_to(method_snap))
        ]
        snap_method_raw_rels = {sf.relative_to(method_snap).as_posix() for sf in snap_method_files}
        snap_method_cmp = {_fs_rel_compare_key(r) for r in snap_method_raw_rels}
        for req_rel in (
            Path('AGENTS.md'),
            Path('METHODOLOGY.md'),
            Path('RULES.md'),
            Path('INDEX.md'),
            Path('REFERENCIAS.md'),
        ):
            req_posix = req_rel.as_posix()
            canon_req = repo_root / req_rel
            _assert_no_symlink_ancestors(canon_req)
            if not _has_exact_case_regular_relpath_nofollow(repo_root, req_posix):
                raise ValueError(f'Canonical root method file missing, symlinked, or case-mismatched: {req_posix}')
            if req_posix not in snap_method_cmp:
                raise ValueError(f'Bundled method file missing or case-mismatched relative to canonical root: {req_posix}')

        canon_wf = repo_root / 'docs' / 'production-workflow'
        _assert_no_symlink_ancestors(canon_wf)
        if not _is_real_dir_nofollow(canon_wf) or not _has_exact_case_regular_relpath_nofollow(
            repo_root, 'docs/production-workflow/SESSION-MEMORY.md'
        ):
            raise ValueError('Canonical docs/production-workflow directory missing, symlinked, or case-mismatched')
        if 'docs/production-workflow/SESSION-MEMORY.md' not in snap_method_cmp:
            raise ValueError('Bundled method/docs/production-workflow/SESSION-MEMORY.md is missing')
        if _lexists(repo_root / 'docs' / '.git') or _lexists(canon_wf / '.git'):
            raise ValueError('Nested Git metadata under canonical docs/production-workflow is rejected')
        src_checkout = _locate_verified_git_checkout(source)
        wf_checkout = _locate_verified_git_checkout(canon_wf)
        if (src_checkout is None) != (wf_checkout is None) or (
            src_checkout is not None
            and wf_checkout is not None
            and not _same_fs_entry(src_checkout[0], wf_checkout[0])
        ):
            raise ValueError('Canonical docs/production-workflow belongs to a different Git checkout than plugin source')
        req_root_names = ('AGENTS.md', 'METHODOLOGY.md', 'RULES.md', 'INDEX.md', 'REFERENCIAS.md')
        queried_canon_files = tuple(sorted(snap_method_raw_rels | set(req_root_names)))
        root_doc_tracked = _discover_git_tracked_source_relpaths(
            repo_root,
            subdirs=(),
            exact_files=queried_canon_files,
        )
        wf_tracked = _discover_git_tracked_source_relpaths(
            canon_wf,
            subdirs=None,
            allow_root_dot_git=False,
        )
        if wf_tracked is not None:
            if 'SESSION-MEMORY.md' not in {_fs_rel_compare_key(r) for r in wf_tracked}:
                raise ValueError('Canonical docs/production-workflow/SESSION-MEMORY.md must be tracked in Git')
            root_doc_cmp = {_fs_rel_compare_key(r) for r in root_doc_tracked} if root_doc_tracked is not None else set()
            if root_doc_tracked is None or not (snap_method_cmp | set(req_root_names)).issubset(root_doc_cmp):
                raise ValueError('Every bundled method document must be tracked at its canonical repository root path')
            if sys.platform == 'darwin':
                _assert_darwin_relpaths_resolvable(
                    repo_root,
                    snap_method_raw_rels | set(req_root_names),
                    set(root_doc_tracked),
                    'Every bundled method document must match its tracked canonical repository root file',
                )
            allowed_wf_tracked_raw = {
                f'docs/production-workflow/{r}'
                for r in wf_tracked
                if _is_allowed_packaged_file_rel(Path('method', 'docs', 'production-workflow', *[s for s in r.split('/') if s]))
            }
            expected_wf_rels = {_fs_rel_compare_key(r) for r in allowed_wf_tracked_raw}
            snap_wf_rels = {r for r in snap_method_cmp if r.startswith('docs/production-workflow/')}
            if snap_wf_rels != expected_wf_rels:
                raise ValueError('Bundled method workflow files drifted from tracked canonical docs/production-workflow set')
            if sys.platform == 'darwin':
                snap_wf_raw = {r for r in snap_method_raw_rels if r.startswith('docs/production-workflow/')}
                _assert_darwin_relpaths_resolvable(
                    repo_root,
                    allowed_wf_tracked_raw,
                    snap_wf_raw,
                    'Bundled method workflow files drifted from tracked canonical docs/production-workflow set',
                )
        else:
            for wf_rel in _collect_packaged_source_relpaths(canon_wf.parent, None, subdirs=('production-workflow',)):
                rel_wf_posix = _fs_rel_compare_key(f'docs/{wf_rel.as_posix()}')
                if not _is_allowed_packaged_file_rel(Path('method', 'docs') / wf_rel):
                    continue
                if rel_wf_posix not in snap_method_cmp:
                    raise ValueError(f'Bundled method workflow file missing or case-mismatched: {rel_wf_posix}')

        canon_dir_cache: dict[Path, tuple[dict[str, os.DirEntry], list[os.DirEntry]]] = {}
        for snap_f in snap_method_files:
            rel = snap_f.relative_to(method_snap)
            rel_posix = rel.as_posix()
            resolved_root_rel = _resolve_exact_case_regular_relpath_nofollow(
                repo_root, rel_posix, _dir_cache=canon_dir_cache
            )
            if resolved_root_rel is None:
                raise ValueError(
                    f'Bundled method file has no exact-case canonical regular root source during snapshot: {rel_posix}'
                )
            root_f = repo_root / resolved_root_rel
            _assert_no_symlink_ancestors(root_f)
            root_bytes = _read_regular_file_nofollow(root_f)
            snap_bytes = _read_regular_file_nofollow(snap_f)
            if hashlib.sha256(root_bytes).digest() != hashlib.sha256(snap_bytes).digest():
                raise ValueError(f'Bundled method file drifted from canonical root during snapshot: {rel_posix}')
            if os.name != 'nt' and _is_posix_source_executable(root_f) != _is_posix_source_executable(snap_f):
                raise ValueError(
                    f'Bundled method file executable mode drifted from canonical root during snapshot: {rel_posix}'
                )
    return snap


def _assert_safe_destination_characters(destination: Path | str) -> None:
    s = str(destination)
    if '`' in s or any(ord(ch) < 32 or ord(ch) == 0x7F or (0xD800 <= ord(ch) <= 0xDFFF) for ch in s):
        raise ValueError('Destination path must not contain backticks, control characters, or unpaired surrogates')


def payload(source, destination, *, expected_version: str | None = None):
    _assert_safe_destination_characters(destination)
    checked_src = _assert_no_symlink_ancestors(source)
    checked_dst = _assert_no_symlink_ancestors(destination)
    orig_source = _strip_win_local_verbatim_path(checked_src.resolve(strict=True))
    canon_dst = _strip_win_local_verbatim_path(checked_dst.resolve(strict=False))
    _assert_safe_destination_characters(canon_dst)
    if (
        _is_same_or_descendant_fs(orig_source, canon_dst)
        or _is_same_or_descendant_fs(canon_dst, orig_source)
    ):
        raise ValueError('Source and destination must not overlap')
    opt_repo = _canonical_smard_repo_root(orig_source)
    if opt_repo is not None:
        repo_res = _assert_no_symlink_ancestors(opt_repo)
        docs_dir = repo_res / 'docs'
        if _lexists(docs_dir) and _is_reparse_or_symlink(docs_dir):
            raise ValueError('Canonical docs directory must not be a symlink or junction: ' + str(docs_dir))
        wf_dir = docs_dir / 'production-workflow'
        if _lexists(wf_dir) and _is_reparse_or_symlink(wf_dir):
            raise ValueError('Canonical production-workflow directory must not be a symlink or junction: ' + str(wf_dir))
        protected_canon = [
            wf_dir,
            orig_source.parent / 'sync-method.ps1',
            *(repo_res / name for name in ('AGENTS.md', 'METHODOLOGY.md', 'RULES.md', 'INDEX.md', 'REFERENCIAS.md')),
        ]
        src_method_dir = orig_source / 'method'
        if _is_real_dir_nofollow(src_method_dir):
            for mf in _iter_tree_files_nofollow(src_method_dir, skip_bytecode=True):
                rel_mf = mf.relative_to(src_method_dir)
                if _is_allowed_packaged_file_rel(Path('method') / rel_mf):
                    protected_canon.append(repo_res / rel_mf)
        for prot in protected_canon:
            _assert_no_symlink_ancestors(prot)
            if _is_same_or_descendant_fs(canon_dst, prot) or _is_same_or_descendant_fs(prot, canon_dst):
                raise ValueError('Destination must not overlap canonical repository method sources: ' + str(prot))
    tmp_base = _select_external_temp_base(orig_source)
    with _private_temp_dir(prefix='smard-codex-src-', dir_path=tmp_base) as snap_tmp:
        snap_source = _snapshot_source_tree(orig_source, Path(snap_tmp))
        return _payload_from_tree(
            snap_source,
            orig_source,
            canon_dst,
            expected_version=expected_version,
            already_snapshotted=True,
        )


def _validate_portable_packaged_rel_posix(posix_rel: str) -> None:
    if not posix_rel or '\\' in posix_rel:
        raise ValueError(f'Empty or backslash-containing packaged path rejected: {ascii(posix_rel)}')
    _assert_posix_utf8_fs_roundtrip(posix_rel)
    if len(posix_rel) > 1024:
        raise ValueError(f'Overlong packaged relative path ({len(posix_rel)} chars > 1024) rejected')
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in posix_rel):
        raise ValueError(f'Unpaired surrogate in packaged path rejected: {ascii(posix_rel)}')
    segs = posix_rel.split('/')
    if len(segs) > 32:
        raise ValueError(f'Excessive packaged directory nesting depth ({len(segs)} > 32) rejected: {ascii(posix_rel)}')
    for seg in segs:
        if not seg or seg in {'.', '..'} or seg[-1] in {' ', '.'}:
            raise ValueError(f'Non-portable packaged path segment {ascii(seg)} rejected: {ascii(posix_rel)}')
        if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch in '<>:"|?*' for ch in seg):
            raise ValueError(f'Control or Windows-incompatible character in packaged path segment {ascii(seg)}: {ascii(posix_rel)}')
        stem = seg.split('.', 1)[0].rstrip(' .').upper()
        if stem in _WIN_RESERVED_DOS_STEMS:
            raise ValueError(f'Reserved Windows DOS name in packaged path segment {ascii(seg)}: {ascii(posix_rel)}')


def _register_case_safe_path(posix_rel: str, seen_files_ci: dict[str, str], seen_dirs_ci: dict[str, str]) -> None:
    _validate_portable_packaged_rel_posix(posix_rel)
    parts = posix_rel.split('/')
    for depth in range(1, len(parts)):
        dir_exact = '/'.join(parts[:depth])
        dir_ci = unicodedata.normalize('NFC', dir_exact).casefold()
        if dir_ci in seen_files_ci:
            raise ValueError(f'File/directory case collision rejected: {seen_files_ci[dir_ci]} vs {posix_rel}')
        if dir_ci in seen_dirs_ci and seen_dirs_ci[dir_ci] != dir_exact:
            raise ValueError(f'Directory casing collision rejected: {seen_dirs_ci[dir_ci]} vs {dir_exact}')
        seen_dirs_ci[dir_ci] = dir_exact
    file_ci = unicodedata.normalize('NFC', posix_rel).casefold()
    if file_ci in seen_dirs_ci:
        raise ValueError(f'Directory/file case collision rejected: {seen_dirs_ci[file_ci]} vs {posix_rel}')
    if file_ci in seen_files_ci and seen_files_ci[file_ci] != posix_rel:
        raise ValueError(f'Case-colliding packaged output paths rejected: {seen_files_ci[file_ci]} vs {posix_rel}')
    seen_files_ci[file_ci] = posix_rel


def _payload_from_tree(
    source,
    reported_source,
    destination,
    *,
    expected_version: str | None = None,
    already_snapshotted: bool = False,
):
    _assert_safe_destination_characters(destination)
    meta = read_manifest(source)
    if expected_version is not None and meta['version'] != expected_version:
        raise ValueError(
            f'Plugin manifest version changed concurrently during build ({expected_version!r} -> {meta["version"]!r})'
        )
    skills_dir = source / 'skills'
    if not _is_real_dir_nofollow(skills_dir):
        raise ValueError('Missing upstream skills directory')
    root = destination / 'plugins' / NAME
    result: dict[str, bytes] = {}
    source_hashes: dict[str, str] = {}
    seen_files_ci: dict[str, str] = {}
    seen_dirs_ci: dict[str, str] = {}

    def _put_output(posix_rel: str, data: bytes) -> None:
        _register_case_safe_path(posix_rel, seen_files_ci, seen_dirs_ci)
        result[posix_rel] = data

    tracked_rels = None if already_snapshotted else _discover_git_tracked_source_relpaths(source)
    ordered_rels: list[Path] = []
    by_top: dict[str, list[Path]] = {f: [] for f in _PACKAGED_SOURCE_SUBDIRS}
    for r in _collect_packaged_source_relpaths(source, tracked_rels):
        by_top[r.parts[0]].append(r)
    for folder in ('skills', 'method', 'agents', 'assets', 'scripts', 'rules', 'commands'):
        ordered_rels.extend(by_top.get(folder, ()))
    executable_outputs: list[str] = []
    for rel in ordered_rels:
        file = source / rel
        raw = _read_regular_file_nofollow(file)
        rel_posix = rel.as_posix()
        if rel_posix in source_hashes:
            raise ValueError(f'Duplicate packaged output path: {rel_posix!r}')
        source_hashes[rel_posix] = hashlib.sha256(raw).hexdigest()
        if rel.parts[0] == 'skills' and file.name == 'SKILL.md':
            src_text = raw.decode('utf-8')
            root_posix = root.as_posix()
            precedence_pat = r'Precedence of the ROOT:.*?packaged copy `\$\{CLAUDE_PLUGIN_ROOT\}/method`\.'
            combined_pat = re.compile(rf'({precedence_pat})|(\$\{{CLAUDE_PLUGIN_ROOT\}})|(\$ARGUMENTS)', flags=re.S)
            scrubbed = combined_pat.sub('', src_text)
            if '${user_config.' in scrubbed or '${CLAUDE_PLUGIN_ROOT}' in scrubbed:
                raise ValueError('Unresolved skill variable: ' + str(rel))

            def _replace_skill_token(m: re.Match[str]) -> str:
                if m.group(1) is not None:
                    return f'ROOT for this Codex installation: `{root_posix}/method`.'
                if m.group(2) is not None:
                    return root_posix
                return "the operator's current request in this Codex chat"

            text = combined_pat.sub(_replace_skill_token, src_text)
            raw = text.encode('utf-8')
        out_posix = (Path('plugins') / NAME / rel).as_posix()
        _put_output(out_posix, raw)
        if _is_posix_source_executable(file):
            executable_outputs.append(out_posix)
    prefix_skills = f'plugins/{NAME}/skills/'
    skill_names = sorted(
        out_rel[len(prefix_skills) :].split('/', 1)[0]
        for out_rel in result
        if out_rel.startswith(prefix_skills)
        and out_rel[len(prefix_skills) :].count('/') == 1
        and out_rel.endswith('/SKILL.md')
    )
    if len(skill_names) < 10 or 'handoff-ledger' not in skill_names:
        raise ValueError('Incomplete upstream skill pack')
    for relative in ('AGENTS.md', 'METHODOLOGY.md', 'RULES.md', 'INDEX.md',
                     'docs/production-workflow/SESSION-MEMORY.md'):
        if (Path('plugins') / NAME / 'method' / relative).as_posix() not in result:
            raise ValueError('Missing packaged contract: ' + relative)
    native = {k: meta[k] for k in ('name', 'description', 'author', 'repository', 'license') if k in meta}
    native.update(version=meta['version'] + '-codex.' + ADAPTER_VERSION, skills='./skills/')
    _put_output((Path('plugins') / NAME / '.codex-plugin/plugin.json').as_posix(), encode(native))
    _put_output('.agents/plugins/marketplace.json', encode({'name': MARKETPLACE, 'plugins': [
        {'name': NAME, 'source': {'source': 'local', 'path': './plugins/' + NAME},
         'policy': {'installation': 'AVAILABLE', 'authentication': 'ON_USE'}, 'category': 'Productivity'}]}))
    receipt = {'adapter_version': ADAPTER_VERSION, 'upstream_version': meta['version'],
               'source': str(reported_source), 'destination': str(destination),
               'skills': skill_names, 'executable_paths': sorted(executable_outputs),
               'source_sha256': source_hashes,
               'output_sha256': {p: hashlib.sha256(b).hexdigest() for p, b in result.items()}}
    _put_output('build-receipt.json', encode(receipt))
    return result, receipt


def _assert_darwin_relpaths_resolvable(
    base_dir: Path,
    expected_rels: set[str] | dict[str, object],
    observed_rels: set[str] | dict[str, object],
    err_msg: str,
) -> None:
    if sys.platform != 'darwin':
        return
    obs_by_cmp = {_fs_rel_compare_key(r): r for r in observed_rels}
    for exp_rel in expected_rels:
        obs_rel = obs_by_cmp.get(_fs_rel_compare_key(exp_rel))
        if obs_rel is None:
            raise ValueError(err_msg)
        if obs_rel != exp_rel:
            if not _same_fs_entry(base_dir.joinpath(*exp_rel.split('/')), base_dir.joinpath(*obs_rel.split('/'))):
                raise ValueError(err_msg)


def _verify_existing_destination(destination: Path, expected_files: dict[str, bytes], receipt: dict) -> dict:
    _assert_no_symlink_ancestors(destination)
    if not _is_real_dir_nofollow(destination):
        raise ValueError('Destination exists and is not a regular directory: ' + str(destination))
    _assert_safe_posix_dest_dir_mode(destination)
    actual: dict[str, bytes] = {}
    actual_exec: set[str] = set()
    seen_files_ci: dict[str, str] = {}
    seen_dirs_ci: dict[str, str] = {}
    observed_dirs: set[str] = set()

    stack: list[Path] = [destination]
    while stack:
        cur_dir = stack.pop()
        if _is_reparse_or_symlink(cur_dir):
            raise ValueError('Symlink directory in destination: ' + str(cur_dir))
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        subdirs: list[Path] = []
        for entry in entries:
            ep = Path(entry.path)
            if entry.is_symlink() or _is_reparse_or_symlink(ep):
                raise ValueError('Symlink or junction in destination: ' + str(ep))
            rel_posix = ep.relative_to(destination).as_posix()
            if entry.is_dir(follow_symlinks=False):
                _assert_safe_posix_dest_dir_mode(ep)
                dir_ci = unicodedata.normalize('NFC', rel_posix).casefold()
                if dir_ci in seen_files_ci:
                    raise ValueError(f'Destination file/directory case collision: {seen_files_ci[dir_ci]} vs {rel_posix}')
                if dir_ci in seen_dirs_ci and seen_dirs_ci[dir_ci] != rel_posix:
                    raise ValueError(f'Destination directory casing collision: {seen_dirs_ci[dir_ci]} vs {rel_posix}')
                seen_dirs_ci[dir_ci] = rel_posix
                observed_dirs.add(rel_posix)
                subdirs.append(ep)
            else:
                _register_case_safe_path(rel_posix, seen_files_ci, seen_dirs_ci)
                actual[rel_posix] = _read_regular_file_nofollow(ep)
                if _classify_posix_dest_executable(ep):
                    actual_exec.add(rel_posix)
        for sd in reversed(subdirs):
            stack.append(sd)

    seen_exp_files_ci: dict[str, str] = {}
    seen_exp_dirs_ci: dict[str, str] = {}
    expected_dirs: set[str] = set()
    for exp_rel in expected_files:
        _register_case_safe_path(exp_rel, seen_exp_files_ci, seen_exp_dirs_ci)
        parts = exp_rel.split('/')
        for depth in range(1, len(parts)):
            expected_dirs.add('/'.join(parts[:depth]))
    expected_exec = set(receipt.get('executable_paths', ())) if os.name != 'nt' else set()
    observed_dirs_cmp = {_fs_rel_compare_key(d) for d in observed_dirs}
    expected_dirs_cmp = {_fs_rel_compare_key(d) for d in expected_dirs}
    actual_cmp = {_fs_rel_compare_key(k): v for k, v in actual.items()}
    expected_files_cmp = {_fs_rel_compare_key(k): v for k, v in expected_files.items()}
    actual_exec_cmp = {_fs_rel_compare_key(x) for x in actual_exec}
    expected_exec_cmp = {_fs_rel_compare_key(x) for x in expected_exec}
    if (
        observed_dirs_cmp != expected_dirs_cmp
        or actual_cmp != expected_files_cmp
        or (os.name != 'nt' and actual_exec_cmp != expected_exec_cmp)
    ):
        raise ValueError('Destination differs; preserve it and choose a new --output directory')
    _assert_darwin_relpaths_resolvable(
        destination,
        expected_dirs,
        observed_dirs,
        'Destination differs; preserve it and choose a new --output directory',
    )
    _assert_darwin_relpaths_resolvable(
        destination,
        expected_files,
        actual,
        'Destination differs; preserve it and choose a new --output directory',
    )
    return receipt


def _publish_staged_dir_no_clobber(staged: Path, pinned_dst: Path) -> None:
    if os.name != 'nt':
        src_b = os.fsencode(staged)
        dst_b = os.fsencode(pinned_dst)
        if sys.platform.startswith('linux'):
            import platform

            libc = ctypes.CDLL(None, use_errno=True)
            fn = getattr(libc, 'renameat2', None)
            if fn is not None:
                fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                fn.restype = ctypes.c_int
                ctypes.set_errno(0)
                if fn(-100, src_b, -100, dst_b, 1) == 0:
                    return
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(staged), None, str(pinned_dst))
            sc = getattr(libc, 'syscall', None)
            arch = platform.machine().lower()
            is_64bit_abi = sys.maxsize > (1 << 32)
            nr = (
                316
                if arch in {'x86_64', 'amd64'}
                else (276 if arch in {'aarch64', 'arm64'} else None)
            ) if is_64bit_abi else None
            if sc is not None and nr is not None:
                sc.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                sc.restype = ctypes.c_long
                ctypes.set_errno(0)
                if sc(nr, -100, src_b, -100, dst_b, 1) == 0:
                    return
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(staged), None, str(pinned_dst))
        elif sys.platform == 'darwin':
            libc = ctypes.CDLL(None, use_errno=True)
            fn = getattr(libc, 'renamex_np', None)
            if fn is not None:
                fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
                fn.restype = ctypes.c_int
                ctypes.set_errno(0)
                if fn(src_b, dst_b, 4) == 0:
                    return
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(staged), None, str(pinned_dst))
        raise OSError(
            errno.ENOSYS,
            'Atomic non-clobbering directory publish is required on POSIX',
            str(staged),
            None,
            str(pinned_dst),
        )
    # On Windows, os.rename calls MoveFileExW with flags=0 (no MOVEFILE_REPLACE_EXISTING), failing atomically on any existing file or directory.
    os.rename(staged, pinned_dst)


def _write_new_staged_file_nofollow(target: Path, data: bytes, posix_mode: int) -> None:
    _assert_no_symlink_ancestors(target)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, 'O_BINARY', 0)
        | getattr(os, 'O_NOFOLLOW', 0)
    )
    fd = os.open(str(target), flags, posix_mode if os.name != 'nt' else 0o666)
    try:
        if os.name != 'nt' and hasattr(os, 'fchmod'):
            os.fchmod(fd, posix_mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError('Short write while staging packaged file')
            written += n
    finally:
        os.close(fd)


def _chmod_staged_dir_nofollow(dir_path: Path, posix_mode: int) -> None:
    _assert_no_symlink_ancestors(dir_path)
    if not _is_real_dir_nofollow(dir_path):
        raise ValueError('Staged path is not a regular non-symlink directory: ' + str(dir_path))
    if os.name == 'nt':
        return
    o_dir = getattr(os, 'O_DIRECTORY', 0)
    o_nof = getattr(os, 'O_NOFOLLOW', 0)
    if hasattr(os, 'fchmod') and o_dir:
        try:
            fd = os.open(str(dir_path), os.O_RDONLY | o_dir | o_nof)
        except PermissionError:
            st_pre = os.lstat(dir_path)
            if not stat.S_ISDIR(st_pre.st_mode) or stat.S_ISLNK(st_pre.st_mode):
                raise ValueError('Staged directory substituted during chmod: ' + str(dir_path)) from None
            if os.chmod in getattr(os, 'supports_follow_symlinks', set()):
                os.chmod(dir_path, 0o700, follow_symlinks=False)
            else:
                os.chmod(dir_path, 0o700)
            fd = os.open(str(dir_path), os.O_RDONLY | o_dir | o_nof)
            try:
                st_open = os.fstat(fd)
                if (st_open.st_dev, st_open.st_ino) != (st_pre.st_dev, st_pre.st_ino):
                    raise ValueError('Staged directory inode changed during chmod recovery: ' + str(dir_path)) from None
                os.fchmod(fd, posix_mode)
                return
            finally:
                os.close(fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError('Staged directory substituted during chmod: ' + str(dir_path))
            os.fchmod(fd, posix_mode)
            return
        finally:
            os.close(fd)
    if os.chmod in getattr(os, 'supports_follow_symlinks', set()):
        os.chmod(dir_path, posix_mode, follow_symlinks=False)
    else:
        os.chmod(dir_path, posix_mode)


def _mkdirs_with_mode_nofollow(target_dir: Path, posix_mode: int = 0o700) -> None:
    missing: list[Path] = []
    cur = target_dir
    while not _lexists(cur):
        parent = cur.parent
        if parent == cur:
            break
        missing.append(cur)
        cur = parent
    for d in reversed(missing):
        _assert_no_symlink_ancestors(d)
        try:
            d.mkdir(mode=0o700, parents=False, exist_ok=False)
        except FileExistsError:
            if not _is_real_dir_nofollow(d):
                raise
            continue
        if os.name != 'nt':
            _chmod_staged_dir_nofollow(d, posix_mode)


@contextlib.contextmanager
def _private_temp_dir(prefix: str, dir_path: Path | str):
    import shutil

    tmp_str = tempfile.mkdtemp(prefix=prefix, dir=str(dir_path))
    tmp_root = Path(tmp_str)
    if _is_reparse_or_symlink(tmp_root) or not _is_real_dir_nofollow(tmp_root):
        raise ValueError('Newly created temporary directory is not a regular directory: ' + tmp_str)
    created_ino = _inode_id_nofollow(tmp_root)
    body_failed = False
    try:
        if os.name != 'nt':
            _chmod_staged_dir_nofollow(tmp_root, 0o700)
        yield tmp_str
    except BaseException:
        body_failed = True
        raise
    finally:
        if _lexists(tmp_root):
            is_substituted = _is_reparse_or_symlink(tmp_root) or not _is_real_dir_nofollow(tmp_root) or (
                created_ino is not None and _inode_id_nofollow(tmp_root) != created_ino
            )
            if is_substituted:
                if not body_failed:
                    raise ValueError('Temporary directory substituted before cleanup: ' + tmp_str)
            else:
                if os.name != 'nt':
                    with contextlib.suppress(Exception):
                        _chmod_staged_dir_nofollow(tmp_root, 0o700)
                        for root_s, dirs, _ in os.walk(tmp_str, topdown=True, followlinks=False):
                            for d_name in dirs:
                                dp = Path(root_s) / d_name
                                dp_ino = _inode_id_nofollow(dp)
                                if (
                                    not _is_reparse_or_symlink(dp)
                                    and _is_real_dir_nofollow(dp)
                                    and (created_ino is None or (dp_ino is not None and dp_ino[0] == created_ino[0]))
                                ):
                                    _chmod_staged_dir_nofollow(dp, 0o700)
                shutil.rmtree(tmp_str, ignore_errors=body_failed)


def build(source, destination, *, expected_version: str | None = None):
    pinned_dst = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(destination).resolve(strict=False))
    files, receipt = payload(source, pinned_dst, expected_version=expected_version)
    if _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(destination).resolve(strict=False)) != pinned_dst:
        raise ValueError('Destination path mutated during build')
    if _lexists(pinned_dst):
        return _verify_existing_destination(pinned_dst, files, receipt)
    posix_umask = _posix_current_umask() if os.name != 'nt' else 0o022
    exec_file_mode = _posix_umask_filtered_mode(0o755, posix_umask)
    reg_file_mode = _posix_umask_filtered_mode(0o644, posix_umask)
    dir_mode = _posix_umask_filtered_mode(0o755, posix_umask)
    _mkdirs_with_mode_nofollow(pinned_dst.parent, dir_mode)
    if _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(destination).resolve(strict=False)) != pinned_dst:
        raise ValueError('Destination ancestor substituted with symlink during build')
    with _private_temp_dir(prefix='smard-codex-', dir_path=pinned_dst.parent) as temporary:
        temp_root = Path(temporary)
        pinned_temp_ino = _inode_id_nofollow(temp_root)
        staged = temp_root / 'marketplace'
        staged.mkdir(parents=False, exist_ok=False)
        if os.name != 'nt':
            _chmod_staged_dir_nofollow(staged, 0o700)
        staged_dirs: list[Path] = [staged]
        staged_dirs_seen: set[Path] = {staged}
        exec_set = set(receipt.get('executable_paths', ()))
        for rel, raw in files.items():
            parts = rel.split('/')
            cur_d = staged
            for d_seg in parts[:-1]:
                cur_d = cur_d / d_seg
                if cur_d not in staged_dirs_seen:
                    _assert_no_symlink_ancestors(cur_d)
                    cur_d.mkdir(parents=False, exist_ok=False)
                    if os.name != 'nt':
                        _chmod_staged_dir_nofollow(cur_d, 0o700)
                    staged_dirs_seen.add(cur_d)
                    staged_dirs.append(cur_d)
            target = cur_d / parts[-1]
            _write_new_staged_file_nofollow(
                target,
                raw,
                exec_file_mode if rel in exec_set else reg_file_mode,
            )
        if os.name != 'nt':
            for d_path in reversed(staged_dirs):
                _chmod_staged_dir_nofollow(d_path, dir_mode)
        _verify_existing_destination(staged, files, receipt)
        staged_ino = _inode_id_nofollow(staged)
        if pinned_temp_ino is not None and _inode_id_nofollow(temp_root) != pinned_temp_ino:
            raise ValueError('Temporary staging root directory substituted before publish')
        if _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(destination).resolve(strict=False)) != pinned_dst:
            raise ValueError('Destination ancestor substituted with symlink before publish')
        try:
            _publish_staged_dir_no_clobber(staged, pinned_dst)
        except OSError as exc:
            if getattr(exc, 'errno', None) != errno.ENOSYS and _lexists(pinned_dst):
                return _verify_existing_destination(pinned_dst, files, receipt)
            raise
        if staged_ino is not None and _inode_id_nofollow(pinned_dst) != staged_ino:
            raise ValueError('Published destination directory inode drifted from verified staged tree')
    return receipt


def _assert_non_shell_executable_and_args(exe_path: Path, extra_args: list[str]) -> None:
    stem = exe_path.name.split('.', 1)[0].strip().lower()
    if stem in _FORBIDDEN_SHELL_INTERPRETER_STEMS:
        raise ValueError(f'Shell or command interpreter executable rejected: {exe_path}')
    for arg in extra_args:
        if '\x00' in arg or '\r' in arg or '\n' in arg:
            raise ValueError('Control characters in Codex CLI arguments are rejected')
        if os.name == 'nt':
            cleaned_arg = arg.strip().strip('"\'').rstrip(' .').lower()
            if any(cleaned_arg.endswith(ext) for ext in _FORBIDDEN_WIN_BATCH_EXTS):
                raise ValueError(f'Batch wrapper script argument rejected on Windows: {arg!r}')


def _validate_explicit_subprocess_extra_args(
    extra_args: list[str],
    exact_dirs: list[Path],
    subtrees: list[Path],
    common_git_dirs: list[Path],
    *,
    extra_safe_dirs: tuple[Path, ...] | list[Path] = (),
) -> None:
    script_exts = {
        '.js', '.mjs', '.cjs', '.py', '.pyc', '.pyo', '.pyw', '.rb', '.pl', '.php',
        '.lua', '.ts', '.mts', '.cts', '.tsx', '.jsx', '.wasm', '.jar', '.exe', '.com',
        '.dll', '.so', '.dylib',
    }
    after_double_dash = False
    for raw_arg in extra_args:
        if not raw_arg:
            continue
        if not after_double_dash and raw_arg == '--':
            after_double_dash = True
            continue
        is_opt_eq = (not after_double_dash) and raw_arg.startswith('-') and '=' in raw_arg
        cand_val = raw_arg.split('=', 1)[1] if is_opt_eq else raw_arg
        if not cand_val:
            continue
        cand_lstripped_low = cand_val.lstrip().lower()
        if cand_lstripped_low.startswith(('https://', 'http://', 'wss://', 'ws://')) and cand_val == cand_val.strip():
            continue
        if cand_lstripped_low.startswith('file:'):
            raise ValueError(f'file: URI in Codex CLI prefix argument rejected: {raw_arg!r}')
        if _is_win_unc_or_device_path(cand_val) or _is_win_unc_or_device_path(cand_val.lstrip()):
            raise ValueError(f'Windows UNC or device path in Codex CLI prefix argument rejected: {raw_arg!r}')
        if not after_double_dash and not is_opt_eq and cand_val.startswith('-') and '/' not in cand_val and '\\' not in cand_val:
            continue
        clean_val = _strip_win_local_verbatim_str(cand_val)
        cand_p = Path(clean_val)
        cand_trimmed_p = Path(clean_val.strip().rstrip('.'))
        is_path_like = (
            ('/' in clean_val)
            or ('\\' in clean_val)
            or (os.name == 'nt' and (bool(cand_p.drive) or bool(cand_trimmed_p.drive)))
            or (cand_p.suffix.lower() in script_exts)
            or (cand_trimmed_p.suffix.lower() in script_exts)
            or _lexists(cand_p)
            or (os.name == 'nt' and clean_val.strip() != '' and _lexists(Path(clean_val.strip())))
        )
        if not is_path_like:
            continue
        if os.name == 'nt' and (cand_val != cand_val.strip() or clean_val.endswith('.')):
            raise ValueError(
                f'Ambiguous leading/trailing whitespace or trailing dot in Windows path argument rejected: {raw_arg!r}'
            )
        if os.name == 'nt' and cand_p.drive and not cand_p.is_absolute():
            raise ValueError(f'Drive-relative path in Codex CLI prefix argument rejected: {raw_arg!r}')
        if os.name == 'nt':
            checked_p = _assert_no_symlink_ancestors(cand_p)
        else:
            abs_p = cand_p if cand_p.is_absolute() else (Path.cwd() / cand_p)
            _assert_no_symlink_ancestors(abs_p.parent)
            checked_p = abs_p
            if _lexists(checked_p.parent) and _is_posix_world_writable(checked_p.parent):
                raise ValueError(f'World-writable directory in Codex CLI prefix argument rejected: {raw_arg!r}')
            if _has_unsafe_or_forbidden_posix_hops(
                checked_p,
                exact_dirs,
                subtrees,
                common_git_dirs,
                require_existing=False,
                extra_safe_dirs=extra_safe_dirs,
            ):
                raise ValueError(f'Codex CLI prefix argument traverses unsafe or forbidden symlink hop: {raw_arg!r}')
        raw_arg_res = str(checked_p.resolve(strict=False))
        if _is_win_unc_or_device_path(raw_arg_res):
            raise ValueError(f'Resolved Codex CLI prefix argument is a UNC or device path: {raw_arg_res!r}')
        arg_res = _strip_win_local_verbatim_path(Path(raw_arg_res))
        if (_lexists(arg_res) and _is_posix_world_writable(arg_res)) or (
            _lexists(arg_res.parent) and _is_posix_world_writable(arg_res.parent)
        ):
            raise ValueError(f'World-writable path in Codex CLI prefix argument rejected: {raw_arg!r}')
        if (
            _is_forbidden_executable(checked_p, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=extra_safe_dirs)
            or _is_forbidden_executable(arg_res, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=extra_safe_dirs)
            or _is_forbidden_dir(checked_p, exact_dirs, subtrees, common_git_dirs)
            or _is_forbidden_dir(arg_res, exact_dirs, subtrees, common_git_dirs)
        ):
            raise ValueError(f'Codex CLI prefix argument inside forbidden location rejected: {raw_arg!r}')


def _validate_explicit_subprocess_prefix(prefix: list[str], source: Path = SOURCE) -> list[str]:
    if not prefix or not prefix[0].strip():
        raise ValueError('Codex CLI argv prefix must not be empty')
    if _is_win_unc_or_device_path(prefix[0]):
        raise ValueError(f'Windows UNC and device executable paths are rejected: {prefix[0]!r}')
    exe = _strip_win_local_verbatim_path(Path(prefix[0]))
    _assert_non_shell_executable_and_args(exe, prefix[1:])
    if os.name == 'nt' and exe.drive and not exe.is_absolute():
        raise ValueError(f'Drive-relative Codex CLI executable path rejected: {prefix[0]!r}')
    exact_dirs, subtrees, common_git_dirs = _discover_forbidden_locations_with_common_dirs(source)
    trusted_path_dirs = _sanitize_trusted_path_dirs(source)
    _validate_explicit_subprocess_extra_args(
        prefix[1:], exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_path_dirs
    )
    if not exe.is_absolute():
        found = _resolve_trusted_codex_argv(source=source, requested_name=prefix[0])
        if not found:
            raise FileNotFoundError(f'Trusted external Codex CLI executable {prefix[0]!r} not found in PATH')
        return [*found, *prefix[1:]]
    if os.name == 'nt':
        _assert_no_symlink_ancestors(exe)
        if not _is_regular_file_nofollow(exe):
            raise ValueError(f'Codex CLI executable must be a regular non-reparse file on Windows: {exe}')
        if exe.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
            raise ValueError(f'Batch wrapper executable rejected on Windows: {exe}')
        if exe.suffix.lower() not in _WIN_DIRECT_EXE_EXTS:
            raise ValueError(f'Unsupported Windows executable extension: {exe}')
    else:
        _assert_no_symlink_ancestors(exe.parent)
        if _is_posix_world_writable(exe.parent):
            raise ValueError(f'World-writable Codex CLI executable directory rejected: {exe.parent}')
        if not _lexists(exe) or not os.access(exe, os.X_OK):
            raise PermissionError(f'Codex CLI executable is missing or lacks execute permission: {exe}')
    raw_exe_res = str(exe.resolve(strict=True))
    if _is_win_unc_or_device_path(raw_exe_res):
        raise ValueError(f'Resolved Codex CLI executable is a UNC or device path: {raw_exe_res}')
    exe_res = _strip_win_local_verbatim_path(Path(raw_exe_res))
    _assert_non_shell_executable_and_args(exe_res, prefix[1:])
    if not exe_res.is_file():
        raise ValueError(f'Codex CLI executable path is not a regular file: {exe_res}')
    if os.name == 'nt':
        if exe_res.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
            raise ValueError(f'Batch wrapper executable rejected on Windows: {exe_res}')
        if exe_res.suffix.lower() not in _WIN_DIRECT_EXE_EXTS:
            raise ValueError(f'Unsupported Windows executable extension: {exe_res}')
    elif not os.access(exe_res, os.X_OK):
        raise PermissionError(f'Codex CLI executable lacks execute permission: {exe_res}')
    if _is_posix_world_writable(exe_res) or _is_posix_world_writable(exe_res.parent):
        raise ValueError(f'World-writable Codex CLI executable rejected: {exe_res}')
    if os.name != 'nt' and _has_unsafe_or_forbidden_posix_hops(
        exe,
        exact_dirs,
        subtrees,
        common_git_dirs,
        require_existing=True,
        extra_safe_dirs=trusted_path_dirs,
    ):
        raise ValueError(f'Codex CLI executable traverses unsafe or forbidden symlink hop: {exe}')
    if _is_forbidden_executable(
        exe, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_path_dirs
    ) or _is_forbidden_executable(
        exe_res, exact_dirs, subtrees, common_git_dirs, extra_safe_dirs=trusted_path_dirs
    ):
        raise ValueError(f'Codex CLI executable inside forbidden location rejected: {exe_res}')
    invoked_exe = exe_res if os.name == 'nt' else Path(os.path.abspath(str(exe)))
    return [str(invoked_exe), *prefix[1:]]


def _format_env_path_entry(dir_path: Path | str) -> str:
    s = str(dir_path)
    if os.name == 'nt' and ';' in s and not (s.startswith('"') and s.endswith('"')):
        return f'"{s}"'
    return s


def _build_minimal_codex_env(source: Path = SOURCE) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _ALLOWED_SUBPROCESS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    sanitized_dirs = [_format_env_path_entry(p) for p in _sanitize_trusted_path_dirs(source)]
    if sanitized_dirs:
        env['PATH'] = os.pathsep.join(sanitized_dirs)
    elif os.name == 'nt':
        sys_root = os.environ.get('SYSTEMROOT') or r'C:\Windows'
        env['PATH'] = str(Path(sys_root) / 'System32')
    else:
        env['PATH'] = '/usr/bin:/bin'
    if os.name == 'nt':
        env['NoDefaultCurrentDirectoryInExePath'] = '1'
    return env


def _decode_strict_utf8(raw_out: bytes | bytearray | str | None) -> str:
    if raw_out is None:
        return ''
    if isinstance(raw_out, (bytes, bytearray)):
        return bytes(raw_out).decode('utf-8')
    return str(raw_out)


def _format_stderr_safe(raw_err: bytes | bytearray | str | None) -> str:
    if raw_err is None:
        return ''
    if isinstance(raw_err, (bytes, bytearray)):
        return bytes(raw_err).decode('utf-8', errors='replace').strip()
    return str(raw_err).strip()


class _RegistryEntryExistsError(RuntimeError):
    """Raised strictly when a matching marketplace or plugin record already exists in Codex registry output."""


def _validate_marketplace_record_dict(record: dict) -> None:
    if not record or not any(k in _KNOWN_MARKETPLACE_RECORD_KEYS for k in record):
        raise RuntimeError('Unrecognized Codex marketplace dictionary record schema')
    src = record.get('source')
    if src is not None and not isinstance(src, (str, dict)):
        raise RuntimeError('Unrecognized Codex marketplace record source schema')


def _is_canonical_registry_identifier(val: object) -> bool:
    return (
        isinstance(val, str)
        and bool(val)
        and val == val.strip()
        and not any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 0x7F or (0xD800 <= ord(ch) <= 0xDFFF)
            for ch in val
        )
    )


def _record_identifiers(record: dict) -> list[str]:
    out: list[str] = []
    for field in ('name', 'marketplace', 'id'):
        val = record.get(field)
        if val is not None:
            if not _is_canonical_registry_identifier(val):
                raise RuntimeError(f'Unrecognized Codex marketplace record {field!r} value')
            out.append(val)
    return out


def _assert_healthy_cli_probe_envelope(payload_dict: dict, *, container_keys: set[str], label: str) -> None:
    allowed_meta_keys = {'ok', 'success', 'status', 'version', 'schemaVersion'}
    unknown_keys = set(payload_dict) - container_keys - allowed_meta_keys
    if unknown_keys:
        raise RuntimeError(f'Unrecognized or error metadata key(s) in Codex {label} JSON response: {sorted(unknown_keys)}')
    for bkey in ('ok', 'success'):
        if bkey in payload_dict:
            if not isinstance(payload_dict[bkey], bool) or payload_dict[bkey] is False:
                raise RuntimeError(f'Codex {label} reported {bkey}={payload_dict[bkey]!r}')
    if 'status' in payload_dict and payload_dict['status'] is not None:
        st_val = payload_dict['status']
        if not isinstance(st_val, str) or st_val.strip().lower() not in {'ok', 'success'}:
            raise RuntimeError(f'Codex {label} reported non-healthy status={st_val!r}')


def _extract_marketplace_records_strict(listing_payload) -> list[tuple[str | None, dict | str]]:
    """Validate `codex plugin marketplace list --json` fail-closed and return `(map_key, entry)` pairs."""
    if isinstance(listing_payload, list):
        items = [(None, item) for item in listing_payload]
    elif isinstance(listing_payload, dict):
        container_candidates = {'marketplaces', 'items', 'installed'}
        _assert_healthy_cli_probe_envelope(
            listing_payload,
            container_keys=container_candidates,
            label='marketplace list',
        )
        present_keys = [key for key in ('marketplaces', 'items', 'installed') if key in listing_payload]
        if len(present_keys) != 1:
            raise RuntimeError('Unrecognized or ambiguous Codex marketplace list JSON schema')
        container = listing_payload[present_keys[0]]
        if isinstance(container, dict):
            items = []
            for k, v in container.items():
                if not _is_canonical_registry_identifier(k) or not isinstance(v, dict):
                    raise RuntimeError('Unrecognized Codex marketplace map entry schema')
                _validate_marketplace_record_dict(v)
                items.append((k, v))
        elif isinstance(container, list):
            items = [(None, item) for item in container]
        else:
            raise RuntimeError('Unrecognized Codex marketplace list container type')
    else:
        raise RuntimeError('Unrecognized Codex marketplace list JSON payload type')

    for map_key, entry in items:
        if isinstance(entry, str):
            if not _is_canonical_registry_identifier(entry):
                raise RuntimeError('Unrecognized empty or padded Codex marketplace string entry')
            continue
        if isinstance(entry, dict):
            _validate_marketplace_record_dict(entry)
            rec_ids = _record_identifiers(entry)
            if map_key is None and not rec_ids:
                raise RuntimeError('Unrecognized Codex marketplace entry without string identifier')
            continue
        raise RuntimeError('Unrecognized Codex marketplace entry type')
    return items


def _is_valid_remote_host(host: str | None) -> bool:
    import ipaddress

    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    h = host[:-1] if host.endswith('.') else host
    if not h or h.split('.')[-1].isdigit():
        return False
    label_re = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
    return all(bool(label_re.fullmatch(lbl)) for lbl in h.split('.'))


def _is_verifiable_remote_location(raw: str, *, allow_owner_repo: bool = False) -> bool:
    import urllib.parse

    s = raw.strip()
    if not s or '\\' in s or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 0x7F for ch in s):
        return False
    if '://' in s:
        if re.search(r'%(?![0-9A-Fa-f]{2})', s):
            return False
        try:
            parsed = urllib.parse.urlsplit(s)
        except ValueError:
            return False
        scheme = parsed.scheme.lower()
        if scheme not in {'https', 'http', 'ssh', 'git'}:
            return False
        if parsed.query or parsed.fragment or not parsed.netloc or parsed.netloc.endswith(':'):
            return False
        userinfo, has_at, hostport = parsed.netloc.rpartition('@')
        if not hostport or any(ch in hostport for ch in '@\\/?#'):
            return False
        if has_at and (not userinfo or any(ch in userinfo for ch in '@\\/?#')):
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is not None and not (1 <= port <= 65535):
            return False
        if not _is_valid_remote_host(parsed.hostname):
            return False
        for auth_part in (parsed.username, parsed.password):
            if auth_part is not None:
                try:
                    dec_auth = urllib.parse.unquote(auth_part, errors='strict')
                except UnicodeDecodeError:
                    return False
                if any(ord(ch) < 32 or ord(ch) == 0x7F or ch.isspace() or ch in '\\/@' for ch in dec_auth):
                    return False
        path_clean = parsed.path.strip('/')
        if not path_clean:
            return False
        for raw_seg in path_clean.split('/'):
            if not raw_seg:
                return False
            try:
                dec_seg = urllib.parse.unquote(raw_seg, errors='strict')
            except UnicodeDecodeError:
                return False
            if (
                not dec_seg
                or dec_seg in {'.', '..'}
                or '/' in dec_seg
                or '\\' in dec_seg
                or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in dec_seg)
            ):
                return False
        return True
    if s.startswith('git@'):
        rest = s[4:]
        if rest.startswith('['):
            end_brk = rest.find(']')
            if end_brk <= 1 or end_brk + 1 >= len(rest) or rest[end_brk + 1] != ':':
                return False
            host = rest[1:end_brk]
            repo_path = rest[end_brk + 2 :]
        else:
            if ':' not in rest:
                return False
            host, repo_path = rest.split(':', 1)
            if '[' in host or ']' in host or ':' in host:
                return False
        repo_clean = repo_path.strip('/')
        return bool(
            _is_valid_remote_host(host)
            and repo_clean
            and not any(seg in {'', '.', '..'} for seg in repo_clean.split('/'))
        )
    if allow_owner_repo:
        owner_seg_re = re.compile(r'^[A-Za-z0-9._-]+$')
        parts = s.split('/')
        return len(parts) == 2 and all(
            seg and seg not in {'.', '..'} and bool(owner_seg_re.fullmatch(seg))
            for seg in parts
        )
    return False


def _marketplace_record_has_verifiable_location(record: dict) -> bool:
    has_local_path = False
    has_remote_loc = False
    if 'path' in record and record.get('path') is not None:
        p = record.get('path')
        if not isinstance(p, str) or not p.strip():
            return False
        has_local_path = True
    for top_rkey in ('url', 'repo', 'repository'):
        if top_rkey in record and record.get(top_rkey) is not None:
            rv_top = record.get(top_rkey)
            if not isinstance(rv_top, str) or not _is_verifiable_remote_location(
                rv_top,
                allow_owner_repo=(top_rkey in {'repo', 'repository'}),
            ):
                return False
            has_remote_loc = True
    is_declared_local = False
    if 'type' in record and record.get('type') is not None:
        t = record.get('type')
        if not isinstance(t, str) or not t.strip():
            return False
        if t.strip().lower() in {'local', 'directory', 'path', 'file'}:
            is_declared_local = True
    src = record.get('source')
    if isinstance(src, dict):
        for kind_key in ('source', 'type'):
            kv = src.get(kind_key)
            if kv is not None:
                if not isinstance(kv, str) or not kv.strip():
                    return False
                if kv.strip().lower() in {'local', 'directory', 'path', 'file'}:
                    is_declared_local = True
        if 'path' in src and src.get('path') is not None:
            sp = src.get('path')
            if not isinstance(sp, str) or not sp.strip():
                return False
            has_local_path = True
        for rkey in ('url', 'repo', 'repository'):
            if rkey in src and src.get(rkey) is not None:
                rv = src.get(rkey)
                if not isinstance(rv, str) or not _is_verifiable_remote_location(
                    rv,
                    allow_owner_repo=(rkey in {'repo', 'repository'}),
                ):
                    return False
                has_remote_loc = True
    elif isinstance(src, str):
        s = src.strip()
        if not s:
            return False
        s_low = s.lower()
        if s_low in {'local', 'directory', 'path', 'file'}:
            is_declared_local = True
        elif s_low in {'git', 'github', 'remote', 'url', 'http', 'https', 'registry'}:
            pass
        elif '://' in s or s.startswith('git@'):
            if not _is_verifiable_remote_location(s):
                return False
            has_remote_loc = True
        else:
            has_local_path = True
    if is_declared_local or has_local_path:
        if has_remote_loc or not has_local_path:
            return False
        has_conflict, checked_local = _extract_record_local_path_status(record)
        return (not has_conflict) and (checked_local is not None)
    return has_remote_loc


def _assert_marketplace_absent_preflight(listing_payload, target_name: str) -> None:
    """Verify `target_name` is confirmed absent in `codex plugin marketplace list --json` (fail-closed)."""
    records = _extract_marketplace_records_strict(listing_payload)
    for map_key, entry in records:
        if isinstance(entry, str):
            if entry == target_name:
                raise _RegistryEntryExistsError(
                    f'Marketplace {target_name!r} is already registered; remove it explicitly before running --install'
                )
        else:
            rec_idents = _record_identifiers(entry)
            if map_key == target_name or target_name in rec_idents:
                raise _RegistryEntryExistsError(
                    f'Marketplace {target_name!r} is already registered; remove it explicitly before running --install'
                )
    for _, entry in records:
        if not isinstance(entry, dict) or not _marketplace_record_has_verifiable_location(entry):
            raise RuntimeError(
                'Codex marketplace listing schema lacks verifiable ownership location fields'
            )


def _classify_plugin_state_strict(plugin_list_payload, plugin_id: str) -> str:
    """Validate entire `codex plugin list --json` payload and classify `plugin_id` state without short-circuiting."""
    if not isinstance(plugin_list_payload, dict) or not isinstance(plugin_list_payload.get('installed'), list):
        raise RuntimeError('Unrecognized Codex plugin list JSON schema')
    _assert_healthy_cli_probe_envelope(
        plugin_list_payload,
        container_keys={'installed'},
        label='plugin list',
    )
    matches: list[dict] = []
    for entry in plugin_list_payload['installed']:
        if not isinstance(entry, dict):
            raise RuntimeError('Unrecognized Codex plugin list entry schema')
        ident = entry.get('pluginId')
        if not _is_canonical_registry_identifier(ident):
            raise RuntimeError('Unrecognized Codex plugin list entry without canonical string pluginId')
        if not isinstance(entry.get('installed'), bool):
            raise RuntimeError(f'Unrecognized Codex plugin list missing or non-boolean installed field for {ident!r}')
        if not isinstance(entry.get('enabled'), bool):
            raise RuntimeError(f'Unrecognized Codex plugin list missing or non-boolean enabled field for {ident!r}')
        if ident == plugin_id:
            matches.append(entry)
    if not matches:
        return 'absent'
    if len(matches) > 1:
        return 'conflicting_multiple'
    rec = matches[0]
    inst = rec.get('installed')
    enab = rec.get('enabled')
    if not isinstance(inst, bool) or not isinstance(enab, bool):
        return 'ambiguous'
    if inst is False and enab is False:
        return 'present_uninstalled'
    if inst is False and enab is True:
        return 'ambiguous'
    if inst is True and enab is True:
        return 'installed_enabled'
    return 'installed_disabled'


def _assert_plugin_absent_preflight(plugin_list_payload, plugin_id: str) -> None:
    """Verify `plugin_id` has no pre-existing entry in `codex plugin list --json` (fail-closed)."""
    state = _classify_plugin_state_strict(plugin_list_payload, plugin_id)
    if state != 'absent':
        raise _RegistryEntryExistsError(
            f'Plugin {plugin_id!r} preflight state is {state!r}; remove it explicitly before running --install'
        )


def _run_cli_step(runner, command: list[str], run_kw: dict) -> subprocess.CompletedProcess:
    response = runner(command, **run_kw)
    if response.returncode != 0:
        raise subprocess.CalledProcessError(
            response.returncode,
            command,
            output=response.stdout,
            stderr=response.stderr,
        )
    return response


def _validate_install_destination_boundary(
    destination,
    pinned_expected: Path | None = None,
    expected_receipt: dict | None = None,
    pinned_tree_snapshot: tuple | None = None,
) -> tuple[Path, tuple]:
    _assert_safe_destination_characters(destination)
    checked = _assert_no_symlink_ancestors(destination)
    _assert_safe_destination_characters(checked)
    if pinned_expected is not None and checked != pinned_expected:
        raise ValueError('Destination path mutated during installation')
    if not _is_real_dir_nofollow(checked):
        raise ValueError('Installation destination must exist as a regular non-symlink local directory: ' + str(checked))
    all_files = _iter_tree_files_nofollow(checked, skip_bytecode=False)
    mp_manifest_path = checked / '.agents' / 'plugins' / 'marketplace.json'
    if not _is_regular_file_nofollow(mp_manifest_path):
        raise ValueError('Installation destination is missing .agents/plugins/marketplace.json: ' + str(checked))
    mp_meta = _strict_json_loads(_read_regular_file_nofollow(mp_manifest_path).decode('utf-8'))
    if not isinstance(mp_meta, dict) or mp_meta.get('name') != MARKETPLACE:
        raise ValueError(f'Installation destination marketplace name must equal {MARKETPLACE!r}')
    mp_plugins = mp_meta.get('plugins')
    if not isinstance(mp_plugins, list) or any(not isinstance(item, dict) for item in mp_plugins):
        raise ValueError('Installation destination marketplace plugins list is invalid')
    if len(mp_plugins) != 1 or mp_plugins[0].get('name') != NAME:
        raise ValueError(f'Installation destination marketplace manifest must declare only plugin {NAME!r}')
    expected_source = {'source': 'local', 'path': './plugins/' + NAME}
    if mp_plugins[0].get('source') != expected_source:
        raise ValueError(f'Installation destination plugin source must equal {expected_source!r}')
    packaged_plugin_root = checked / 'plugins' / NAME
    native_manifest_path = packaged_plugin_root / '.codex-plugin' / 'plugin.json'
    if not _is_real_dir_nofollow(packaged_plugin_root) or not _is_regular_file_nofollow(native_manifest_path):
        raise ValueError('Installation destination is missing packaged local plugin manifest under plugins/' + NAME)
    native_meta = _strict_json_loads(_read_regular_file_nofollow(native_manifest_path).decode('utf-8'))
    if not isinstance(native_meta, dict) or native_meta.get('name') != NAME:
        raise ValueError(f'Installation destination native plugin manifest name must equal {NAME!r}')
    native_ver = native_meta.get('version')
    if not isinstance(native_ver, str) or not _SAFE_VERSION_RE.fullmatch(native_ver):
        raise ValueError('Installation destination native plugin manifest has invalid version')
    if native_meta.get('skills') != './skills/':
        raise ValueError("Installation destination native plugin manifest skills path must equal './skills/'")
    if not _is_real_dir_nofollow(packaged_plugin_root / 'skills'):
        raise ValueError('Installation destination is missing packaged skills directory under plugins/' + NAME)
    _assert_safe_posix_dest_dir_mode(checked)

    actual_hashes: dict[str, str] = {}
    actual_exec_rels: set[str] = set()
    seen_dst_files_ci: dict[str, str] = {}
    seen_dst_dirs_ci: dict[str, str] = {}
    for fp in all_files:
        raw_rel = fp.relative_to(checked).as_posix()
        _register_case_safe_path(raw_rel, seen_dst_files_ci, seen_dst_dirs_ci)
        is_exec_fp = _classify_posix_dest_executable(fp)
        if raw_rel == 'build-receipt.json':
            if is_exec_fp:
                raise ValueError('Installation destination build-receipt.json must not be executable')
            continue
        actual_hashes[raw_rel] = hashlib.sha256(_read_regular_file_nofollow(fp)).hexdigest()
        if is_exec_fp:
            actual_exec_rels.add(raw_rel)
    expected_first_pass_files = {fp.relative_to(checked).as_posix() for fp in all_files}
    second_pass_files: set[str] = set()
    observed_dirs: set[str] = set()
    dir_stack = [checked]
    while dir_stack:
        cur_d = dir_stack.pop()
        if _is_reparse_or_symlink(cur_d):
            raise ValueError('Symlink or junction directory in installation destination: ' + str(cur_d))
        with os.scandir(cur_d) as it:
            entries = sorted(it, key=lambda e: e.name)
        child_dirs: list[Path] = []
        for entry in entries:
            ep = Path(entry.path)
            if entry.is_symlink() or _is_reparse_or_symlink(ep):
                raise ValueError('Symlink or junction in installation destination: ' + str(ep))
            if entry.is_dir(follow_symlinks=False):
                _assert_safe_posix_dest_dir_mode(ep)
                dir_rel = ep.relative_to(checked).as_posix()
                dir_ci = unicodedata.normalize('NFC', dir_rel).casefold()
                if dir_ci in seen_dst_files_ci:
                    raise ValueError(f'Installation destination file/directory collision: {seen_dst_files_ci[dir_ci]} vs {dir_rel}')
                if dir_ci in seen_dst_dirs_ci and seen_dst_dirs_ci[dir_ci] != dir_rel:
                    raise ValueError(f'Installation destination directory collision: {seen_dst_dirs_ci[dir_ci]} vs {dir_rel}')
                seen_dst_dirs_ci[dir_ci] = dir_rel
                observed_dirs.add(dir_rel)
                child_dirs.append(ep)
            else:
                second_pass_files.add(ep.relative_to(checked).as_posix())
        for cd in reversed(child_dirs):
            dir_stack.append(cd)
    if second_pass_files != expected_first_pass_files:
        raise ValueError('Installation destination file set mutated concurrently during verification')

    receipt_file = checked / 'build-receipt.json'
    has_receipt_file = _lexists(receipt_file)
    receipt_raw_bytes = _read_regular_file_nofollow(receipt_file) if has_receipt_file else None
    tree_snapshot = (actual_hashes, observed_dirs, receipt_raw_bytes, frozenset(actual_exec_rels))
    if pinned_tree_snapshot is not None and tree_snapshot != pinned_tree_snapshot:
        raise ValueError('Installation destination contents drifted from verified preflight snapshot')

    bound_receipt: dict | None = None
    if expected_receipt is not None:
        if not isinstance(expected_receipt, dict):
            raise ValueError('expected_receipt must be a dictionary')
        if receipt_raw_bytes != encode(expected_receipt):
            raise ValueError('Installation destination build-receipt.json drifted from verified build')
        bound_receipt = expected_receipt
    elif has_receipt_file:
        parsed_receipt = _strict_json_loads(receipt_raw_bytes.decode('utf-8'))
        if not isinstance(parsed_receipt, dict):
            raise ValueError('Installation destination build-receipt.json must be a JSON object')
        bound_receipt = parsed_receipt

    actual_hashes_cmp = {_fs_rel_compare_key(k): v for k, v in actual_hashes.items()}
    prefix_skills = f'plugins/{NAME}/skills/'
    packaged_skills = sorted(
        rel_k[len(prefix_skills) :].split('/', 1)[0]
        for rel_k in actual_hashes_cmp
        if rel_k.startswith(prefix_skills)
        and rel_k[len(prefix_skills) :].count('/') == 1
        and rel_k.endswith('/SKILL.md')
    )
    if len(packaged_skills) < 10 or 'handoff-ledger' not in packaged_skills:
        raise ValueError('Installation destination has incomplete packaged skill pack')
    for req_contract in (
        'AGENTS.md',
        'METHODOLOGY.md',
        'RULES.md',
        'INDEX.md',
        'docs/production-workflow/SESSION-MEMORY.md',
    ):
        if f'plugins/{NAME}/method/{req_contract}' not in actual_hashes_cmp:
            raise ValueError('Installation destination is missing packaged method contract: ' + req_contract)
    if bound_receipt is None:
        raise ValueError('Installation destination is missing build-receipt.json (drifted from verified build)')

    rec_dst = bound_receipt.get('destination')
    if not isinstance(rec_dst, str) or not rec_dst.strip():
        raise ValueError('Installation destination build-receipt.json is missing destination path')
    checked_rec_dst = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(rec_dst).resolve(strict=False))
    checked_resolved = _strip_win_local_verbatim_path(checked.resolve(strict=True))
    if not _same_fs_entry(checked_rec_dst, checked_resolved):
        raise ValueError(
            'Installation destination path does not match build-receipt.json destination; rebuild for this --output path'
        )
    out_hashes = bound_receipt.get('output_sha256')
    if not isinstance(out_hashes, dict) or not out_hashes or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in out_hashes.items()
    ):
        raise ValueError('Installation destination build-receipt.json has invalid output_sha256 map')
    seen_out_files_ci: dict[str, str] = {}
    seen_out_dirs_ci: dict[str, str] = {}
    for exp_rel in out_hashes:
        _register_case_safe_path(exp_rel, seen_out_files_ci, seen_out_dirs_ci)
    raw_exec_paths = bound_receipt.get('executable_paths', [])
    if not isinstance(raw_exec_paths, list) or not all(isinstance(ep_k, str) and ep_k in out_hashes for ep_k in raw_exec_paths):
        raise ValueError('Installation destination build-receipt.json has invalid executable_paths list')
    if len(set(raw_exec_paths)) != len(raw_exec_paths):
        raise ValueError('Installation destination build-receipt.json has duplicate executable_paths entries')
    expected_dirs: set[str] = set()
    for exp_rel in out_hashes:
        parts = exp_rel.split('/')
        for depth in range(1, len(parts)):
            expected_dirs.add('/'.join(parts[:depth]))
    out_hashes_cmp = {_fs_rel_compare_key(k): v for k, v in out_hashes.items()}
    observed_dirs_cmp = {_fs_rel_compare_key(d) for d in observed_dirs}
    expected_dirs_cmp = {_fs_rel_compare_key(d) for d in expected_dirs}
    actual_exec_cmp = {_fs_rel_compare_key(x) for x in actual_exec_rels}
    expected_exec_cmp = {_fs_rel_compare_key(x) for x in raw_exec_paths}
    if (
        actual_hashes_cmp != out_hashes_cmp
        or observed_dirs_cmp != expected_dirs_cmp
        or (os.name != 'nt' and actual_exec_cmp != expected_exec_cmp)
    ):
        raise ValueError('Installation destination contents drifted from verified build receipt')
    _assert_darwin_relpaths_resolvable(
        checked,
        expected_dirs,
        observed_dirs,
        'Installation destination contents drifted from verified build receipt',
    )
    _assert_darwin_relpaths_resolvable(
        checked,
        out_hashes,
        actual_hashes,
        'Installation destination contents drifted from verified build receipt',
    )

    return checked, tree_snapshot


def _extract_record_local_path_status(record: dict) -> tuple[bool, Path | None]:
    """Validate `path` and `source.path` consistently; return `(has_conflict, validated_local_path)`."""
    for remote_field in ('url', 'repo', 'repository'):
        if remote_field in record and record.get(remote_field) is not None:
            return True, None
    if 'type' in record:
        top_type = record.get('type')
        if not isinstance(top_type, str) or top_type.strip().lower() not in {'local', 'directory', 'path', 'file'}:
            return True, None
    candidates: list[str] = []
    if 'path' in record and record.get('path') is not None:
        p = record.get('path')
        if not isinstance(p, str) or not p.strip():
            return True, None
        candidates.append(p)
    src = record.get('source')
    if src is not None:
        if isinstance(src, dict):
            if not src or not set(src.keys()).issubset({'source', 'type', 'path'}):
                return True, None
            for kind_key in ('source', 'type'):
                if kind_key in src and src.get(kind_key) is not None:
                    src_kind = src.get(kind_key)
                    if not isinstance(src_kind, str) or src_kind.strip().lower() not in {'local', 'directory', 'path', 'file'}:
                        return True, None
                elif kind_key in src:
                    return True, None
            if 'path' in src:
                sp = src.get('path')
                if not isinstance(sp, str) or not sp.strip():
                    return True, None
                candidates.append(sp)
        elif isinstance(src, str):
            src_stripped = src.strip()
            src_low = src_stripped.lower()
            if not src_stripped:
                return True, None
            if src_low in {'local', 'directory', 'path', 'file'}:
                pass
            elif '://' in src_stripped or src_stripped.startswith('git@') or src_low in {
                'git', 'github', 'remote', 'url', 'http', 'https', 'registry'
            }:
                return True, None
            else:
                candidates.append(src)
        else:
            return True, None
    if not candidates:
        return False, None
    validated_paths: list[Path] = []
    for raw_c in candidates:
        try:
            validated_paths.append(_assert_no_symlink_ancestors(raw_c))
        except (OSError, ValueError, TypeError):
            return True, None
    first = validated_paths[0]
    for other in validated_paths[1:]:
        if not _same_fs_entry(first, other):
            return True, None
    return False, first


def _classify_marketplace_owner_in_probe(listing_payload, target_name: str, expected_dst: Path) -> str:
    """Classify `target_name` ownership across ALL matching records (order-independent)."""
    matched_states: list[str] = []
    for map_key, entry in _extract_marketplace_records_strict(listing_payload):
        if isinstance(entry, str):
            if entry == target_name:
                matched_states.append('unverifiable_present')
            continue
        rec_idents = _record_identifiers(entry)
        all_idents = ([map_key] if map_key is not None else []) + rec_idents
        if target_name in all_idents:
            if set(all_idents) != {target_name}:
                matched_states.append('conflicting_identifiers')
                continue
            has_conflict, checked_rec = _extract_record_local_path_status(entry)
            if has_conflict:
                matched_states.append('conflicting_record_paths')
                continue
            if checked_rec is None:
                matched_states.append('unverifiable_present')
                continue
            matched_states.append('owned' if _same_fs_entry(checked_rec, expected_dst) else 'foreign')
    if not matched_states:
        return 'absent'
    if len(matched_states) > 1:
        return 'conflicting_multiple'
    return matched_states[0]


def _marketplace_owned_by_destination_in_probe(listing_payload, target_name: str, expected_dst: Path) -> bool:
    return _classify_marketplace_owner_in_probe(listing_payload, target_name, expected_dst) == 'owned'


def _marketplace_present_in_probe(listing_payload, target_name: str) -> bool:
    try:
        _assert_marketplace_absent_preflight(listing_payload, target_name)
        return False
    except _RegistryEntryExistsError:
        return True


def _plugin_present_in_probe(plugin_list_payload, plugin_id: str) -> bool:
    state = _classify_plugin_state_strict(plugin_list_payload, plugin_id)
    if state in {'installed_enabled', 'installed_disabled'}:
        return True
    if state in {'absent', 'present_uninstalled'}:
        return False
    raise RuntimeError(f'Ambiguous or conflicting Codex plugin state {state!r} for {plugin_id!r}')


def _win_lock_unlock_fd(fd: int, *, unlock: bool) -> None:
    import msvcrt
    from ctypes import wintypes

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ('Internal', ctypes.c_void_p),
            ('InternalHigh', ctypes.c_void_p),
            ('Offset', wintypes.DWORD),
            ('OffsetHigh', wintypes.DWORD),
            ('hEvent', wintypes.HANDLE),
        ]

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    h = wintypes.HANDLE(msvcrt.get_osfhandle(fd))
    ov = _OVERLAPPED()
    if unlock:
        fn = k32.UnlockFileEx
        fn.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_OVERLAPPED)]
        fn.restype = wintypes.BOOL
        if not fn(h, 0, 1, 0, ctypes.byref(ov)):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        fn = k32.LockFileEx
        fn.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(_OVERLAPPED),
        ]
        fn.restype = wintypes.BOOL
        if not fn(h, 0x00000002, 0, 1, 0, ctypes.byref(ov)):
            raise ctypes.WinError(ctypes.get_last_error())


def _resolve_codex_lock_scope_tag() -> str:
    raw_ch = os.environ.get('CODEX_HOME', '')
    if raw_ch and raw_ch.strip() and not _is_win_unc_or_device_path(raw_ch):
        scope_str = _norm_key(Path(os.path.abspath(_strip_win_local_verbatim_str(raw_ch))))
    else:
        try:
            raw_h = str(Path.home())
            if not _is_win_unc_or_device_path(raw_h):
                scope_str = _norm_key(Path(os.path.abspath(_strip_win_local_verbatim_str(raw_h))) / '.codex')
            else:
                scope_str = 'global-codex'
        except Exception:
            scope_str = 'global-codex'
    return hashlib.sha256(scope_str.encode('utf-8', errors='surrogatepass')).hexdigest()[:16]


@contextlib.contextmanager
def _codex_install_mutex():
    """Serialize local `install()` runs across processes fail-closed using a CODEX_HOME-scoped OS file lock."""
    lock_fd = None
    locked = False
    try:
        lock_base = _select_external_temp_base(SOURCE)
        scope_tag = _resolve_codex_lock_scope_tag()
        lock_path = lock_base / f'.smard-codex-install-{scope_tag}.lock'
        _assert_no_symlink_ancestors(lock_path)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
        lock_fd = os.open(str(lock_path), flags, 0o600)
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or (
            os.name == 'nt' and (getattr(st_lock, 'st_file_attributes', 0) & _WIN_REPARSE_ATTR)
        ):
            raise ValueError(f'Non-regular Codex install lockfile rejected: {lock_path}')
        if os.name == 'nt':
            _win_lock_unlock_fd(lock_fd, unlock=False)
        else:
            import fcntl

            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        locked = True
    except (KeyboardInterrupt, SystemExit):
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        raise
    except BaseException as exc:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        raise RuntimeError(f'Unable to acquire exclusive Codex installation lock: {exc}') from exc
    try:
        yield
    finally:
        if lock_fd is not None:
            if locked:
                try:
                    if os.name == 'nt':
                        _win_lock_unlock_fd(lock_fd, unlock=True)
                    else:
                        import fcntl

                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass


def _unwrap_real_subprocess_runner(runner) -> tuple[bool, dict]:
    cur = runner
    seen: set[int] = set()
    merged_kw: dict = {}
    has_pos_args = False
    while isinstance(cur, functools.partial) and id(cur) not in seen:
        seen.add(id(cur))
        if cur.args:
            has_pos_args = True
        if cur.keywords:
            # Outer partial keywords take precedence over inner partial keywords unless overridden at call time.
            merged_kw = {**cur.keywords, **merged_kw}
        cur = cur.func
    if cur is not subprocess.run:
        return False, {}
    if has_pos_args:
        raise ValueError('Positional preset arguments on subprocess.run partial are rejected')
    forbidden_presets = set(merged_kw) - {'timeout'}
    if forbidden_presets:
        raise ValueError(
            f'Unsafe or unsupported preset keyword(s) on subprocess.run partial rejected: {sorted(forbidden_presets)}'
        )
    return True, merged_kw


def _classify_cli_add_receipt(
    parsed_payload,
    step_label: str,
    *,
    kind: str,
    expected_dst: Path | None = None,
    expected_plugin_id: str | None = None,
) -> str:
    if not isinstance(parsed_payload, dict):
        raise RuntimeError(f'Codex {step_label} receipt must be a JSON object')
    for err_key in ('error', 'errors', 'failed'):
        if err_key in parsed_payload and parsed_payload[err_key] not in (None, False, '', [], ()):
            raise RuntimeError(f'Codex {step_label} receipt reported failure in {err_key!r}')
    for pre_key in ('alreadyInstalled', 'alreadyRegistered', 'alreadyExists', 'preexisting', 'existed', 'updated'):
        if pre_key in parsed_payload:
            pv = parsed_payload[pre_key]
            if not isinstance(pv, bool):
                raise RuntimeError(f'Unrecognized non-boolean {pre_key!r} field in Codex {step_label} receipt')
            if pv is True:
                raise RuntimeError(f'Codex {step_label} receipt reported pre-existing or updated entry ({pre_key}=True)')
    if kind == 'marketplace':
        for forbidden_pl_key in ('pluginId', 'plugin'):
            if forbidden_pl_key in parsed_payload and parsed_payload[forbidden_pl_key] is not None:
                raise RuntimeError(f'Unexpected {forbidden_pl_key!r} field in Codex {step_label} receipt')
        for mp_key in ('marketplace', 'name', 'id'):
            if mp_key in parsed_payload and parsed_payload[mp_key] is not None:
                mv = parsed_payload[mp_key]
                if not isinstance(mv, str) or mv != MARKETPLACE:
                    raise RuntimeError(
                        f'Codex {step_label} receipt field {mp_key!r} does not match expected marketplace {MARKETPLACE!r}'
                    )
        has_any_loc_field = any(
            k in parsed_payload and parsed_payload[k] is not None
            for k in ('path', 'source', 'url', 'repo', 'repository', 'type')
        )
        if has_any_loc_field:
            loc_conflict, checked_loc = _extract_record_local_path_status(parsed_payload)
            if loc_conflict:
                raise RuntimeError(f'Conflicting or nonlocal location fields in Codex {step_label} receipt')
            if checked_loc is not None and expected_dst is not None and not _same_fs_entry(checked_loc, expected_dst):
                raise RuntimeError(
                    f'Codex {step_label} receipt destination path does not match expected local marketplace directory'
                )
            if ('path' in parsed_payload or 'source' in parsed_payload) and checked_loc is None:
                raise RuntimeError(f'Unverifiable location in Codex {step_label} receipt')
    elif kind == 'plugin':
        for pl_key in ('pluginId', 'id', 'plugin'):
            if pl_key in parsed_payload and parsed_payload[pl_key] is not None:
                pv = parsed_payload[pl_key]
                if not isinstance(pv, str) or pv != expected_plugin_id:
                    raise RuntimeError(
                        f'Codex {step_label} receipt field {pl_key!r} does not match expected plugin {expected_plugin_id!r}'
                    )
        if 'name' in parsed_payload and parsed_payload['name'] is not None:
            nv = parsed_payload['name']
            if not isinstance(nv, str) or nv not in {NAME, expected_plugin_id}:
                raise RuntimeError(f'Codex {step_label} receipt field \'name\' does not match expected plugin {NAME!r}')
        if 'marketplace' in parsed_payload and parsed_payload['marketplace'] is not None:
            mv = parsed_payload['marketplace']
            if not isinstance(mv, str) or mv != MARKETPLACE:
                raise RuntimeError(
                    f'Codex {step_label} receipt field \'marketplace\' does not match expected {MARKETPLACE!r}'
                )

    confirmed_created = False
    for bool_key in ('added', 'created', 'installed', 'changed', 'ok', 'success'):
        if bool_key in parsed_payload:
            val = parsed_payload[bool_key]
            if bool_key == 'installed' and isinstance(val, list):
                continue
            if not isinstance(val, bool):
                raise RuntimeError(f'Unrecognized non-boolean {bool_key!r} field in Codex {step_label} receipt')
            if val is False and bool_key in {'added', 'created', 'installed', 'changed', 'ok', 'success'}:
                raise RuntimeError(f'Codex {step_label} receipt reported no creation ({bool_key}=False)')
            if val is True and bool_key in {'added', 'created'}:
                confirmed_created = True
    for status_key in ('status', 'state', 'result'):
        if status_key in parsed_payload and parsed_payload[status_key] is not None:
            status_val = parsed_payload[status_key]
            if not isinstance(status_val, str) or not status_val.strip():
                raise RuntimeError(f'Unrecognized non-string {status_key!r} field in Codex {step_label} receipt')
            st_norm = status_val.strip().lower()
            if st_norm in {'added', 'created'}:
                confirmed_created = True
            elif st_norm in {'ok', 'success'}:
                pass
            else:
                safe_tok = f'={st_norm!r}' if re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', st_norm) else ' (redacted)'
                raise RuntimeError(
                    f'Codex {step_label} receipt reported non-creating {status_key}{safe_tok}'
                )
    if 'installed' in parsed_payload and isinstance(parsed_payload['installed'], list):
        emb_list = parsed_payload['installed']
        if kind == 'plugin':
            emb_state = _classify_plugin_state_strict({'installed': emb_list}, expected_plugin_id or '')
            if emb_state in {'present_uninstalled', 'ambiguous', 'conflicting_multiple'}:
                raise RuntimeError(
                    f'Codex {step_label} receipt embedded installed list reported invalid state {emb_state!r}'
                )
            if emb_state == 'absent' and confirmed_created:
                raise RuntimeError(
                    f'Codex {step_label} receipt claimed creation while embedded installed list omits {expected_plugin_id!r}'
                )
        elif kind == 'marketplace':
            _extract_marketplace_records_strict({'installed': emb_list})
            if _marketplace_present_in_probe({'installed': emb_list}, MARKETPLACE):
                if (
                    expected_dst is None
                    or _classify_marketplace_owner_in_probe({'installed': emb_list}, MARKETPLACE, expected_dst) != 'owned'
                ):
                    raise RuntimeError(
                        f'Codex {step_label} receipt embedded installed list does not bind {MARKETPLACE!r} to expected destination'
                    )
            elif confirmed_created:
                raise RuntimeError(
                    f'Codex {step_label} receipt claimed creation while embedded installed list omits {MARKETPLACE!r}'
                )
    return 'confirmed_created' if confirmed_created else 'unconfirmed_ok'


def _validate_custom_runner_prefix(raw_prefix: list[str]) -> list[str]:
    if not raw_prefix or not raw_prefix[0].strip():
        raise ValueError('Codex CLI argv prefix must not be empty')
    first = raw_prefix[0]
    if _is_win_unc_or_device_path(first):
        raise ValueError(f'Windows UNC and device executable paths are rejected: {first!r}')
    exe = _strip_win_local_verbatim_path(Path(first))
    _assert_non_shell_executable_and_args(exe, raw_prefix[1:])
    if os.name == 'nt':
        if exe.drive and not exe.is_absolute():
            raise ValueError(f'Drive-relative Codex CLI executable path rejected: {first!r}')
        if exe.suffix.lower() in _FORBIDDEN_WIN_BATCH_EXTS:
            raise ValueError(f'Batch wrapper executable rejected on Windows: {exe}')
    return raw_prefix


def install(
    destination,
    runner=subprocess.run,
    codex=None,
    *,
    source: Path = SOURCE,
    expected_receipt: dict | None = None,
):
    with _codex_install_mutex():
        pinned_dst, _ = _validate_install_destination_boundary(
            destination,
            expected_receipt=expected_receipt,
        )
        uses_real_subprocess, safe_partial_kw = _unwrap_real_subprocess_runner(runner)
        exec_runner = subprocess.run if uses_real_subprocess else runner
        if isinstance(codex, (list, tuple)):
            raw_prefix = [str(x) for x in codex]
            codex_prefix = (
                _validate_explicit_subprocess_prefix(raw_prefix, source=source)
                if uses_real_subprocess
                else _validate_custom_runner_prefix(raw_prefix)
            )
        elif codex is None:
            if uses_real_subprocess:
                found = _resolve_trusted_codex_argv(source=source)
                if not found:
                    raise FileNotFoundError('Trusted external Codex CLI executable not found in PATH')
                codex_prefix = found
            else:
                codex_prefix = ['codex']
        elif uses_real_subprocess:
            codex_prefix = _validate_explicit_subprocess_prefix([str(codex)], source=source)
        else:
            codex_prefix = _validate_custom_runner_prefix([str(codex)])

        effective_receipt = expected_receipt
        if effective_receipt is None:
            _, effective_receipt = payload(source, pinned_dst)
        pinned_dst, locked_tree_snapshot = _validate_install_destination_boundary(
            destination,
            pinned_expected=pinned_dst,
            expected_receipt=effective_receipt,
        )

        minimal_env = _build_minimal_codex_env(source=source)
        if uses_real_subprocess:
            run_kw = {
                **safe_partial_kw,
                'check': False,
                'capture_output': True,
                'text': False,
                'encoding': None,
                'errors': None,
                'shell': False,
                'env': minimal_env,
                **(
                    {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0)}
                    if os.name == 'nt'
                    else {}
                ),
            }
        else:
            run_kw = {'check': True, 'capture_output': True, 'env': minimal_env}

        dst_str = str(pinned_dst)
        plugin_id = NAME + '@' + MARKETPLACE

        mp_probe = _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'], run_kw)
        _assert_marketplace_absent_preflight(_strict_json_loads(_decode_strict_utf8(mp_probe.stdout)), MARKETPLACE)

        pl_probe = _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'list', '--json'], run_kw)
        _assert_plugin_absent_preflight(_strict_json_loads(_decode_strict_utf8(pl_probe.stdout)), plugin_id)

        _validate_install_destination_boundary(
            destination,
            pinned_expected=pinned_dst,
            expected_receipt=effective_receipt,
            pinned_tree_snapshot=locked_tree_snapshot,
        )

        mp_add_cmd = [*codex_prefix, 'plugin', 'marketplace', 'add', dst_str, '--json']
        pl_add_cmd = [*codex_prefix, 'plugin', 'add', plugin_id, '--json']
        pl_list_cmd = [*codex_prefix, 'plugin', 'list', '--json']
        receipts = []
        marketplace_mutated = False
        plugin_mutated = False
        marketplace_in_flight = False
        plugin_in_flight = False
        mp_add_confirmed = False
        pl_add_confirmed = False
        try:
            # Step 1: Register local marketplace and immediately verify exclusive ownership at `pinned_dst` BEFORE `plugin add`.
            marketplace_in_flight = True
            mp_add_resp = _run_cli_step(exec_runner, mp_add_cmd, run_kw)
            parsed_mp_add = _strict_json_loads(_decode_strict_utf8(mp_add_resp.stdout))
            mp_cls = _classify_cli_add_receipt(
                parsed_mp_add,
                'marketplace add',
                kind='marketplace',
                expected_dst=pinned_dst,
            )
            if mp_cls == 'confirmed_created':
                mp_add_confirmed = True
                marketplace_in_flight = False
                marketplace_mutated = True
            receipts.append(parsed_mp_add)

            verify_mp = _run_cli_step(
                exec_runner,
                [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                run_kw,
            )
            mp_post_add_state = _classify_marketplace_owner_in_probe(
                _strict_json_loads(_decode_strict_utf8(verify_mp.stdout)),
                MARKETPLACE,
                pinned_dst,
            )
            if mp_post_add_state != 'owned':
                # Observed ownership discontinuity (`absent`, `foreign`, etc.): our registration is no longer active,
                # so clear creation authority to avoid deleting any subsequent independent registration during rollback.
                marketplace_mutated = False
                marketplace_in_flight = False
                raise RuntimeError(
                    f'Codex did not confirm marketplace {MARKETPLACE!r} bound to {dst_str!r} '
                    f'before plugin installation (observed: {mp_post_add_state})'
                )
            _validate_install_destination_boundary(
                destination,
                pinned_expected=pinned_dst,
                expected_receipt=effective_receipt,
                pinned_tree_snapshot=locked_tree_snapshot,
            )

            # Step 2: Install plugin ONLY after `verify_mp` confirmed `MARKETPLACE` resolves exclusively to `pinned_dst`.
            plugin_in_flight = True
            pl_add_resp = _run_cli_step(exec_runner, pl_add_cmd, run_kw)
            parsed_pl_add = _strict_json_loads(_decode_strict_utf8(pl_add_resp.stdout))
            pl_cls = _classify_cli_add_receipt(
                parsed_pl_add,
                'plugin add',
                kind='plugin',
                expected_plugin_id=plugin_id,
            )
            if pl_cls == 'confirmed_created':
                pl_add_confirmed = True
                plugin_in_flight = False
                plugin_mutated = True
            receipts.append(parsed_pl_add)

            # Step 3: Verify plugin enabled state and re-confirm marketplace ownership + destination snapshot.
            pl_list_resp = _run_cli_step(exec_runner, pl_list_cmd, run_kw)
            parsed_pl_list = _strict_json_loads(_decode_strict_utf8(pl_list_resp.stdout))
            receipts.append(parsed_pl_list)
            final_plugin_state = _classify_plugin_state_strict(parsed_pl_list, plugin_id)
            if final_plugin_state in {'absent', 'present_uninstalled', 'conflicting_multiple', 'ambiguous'}:
                plugin_mutated = False
                plugin_in_flight = final_plugin_state in {'conflicting_multiple', 'ambiguous'}
            verify_final_mp = _run_cli_step(
                exec_runner,
                [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                run_kw,
            )
            final_mp_state = _classify_marketplace_owner_in_probe(
                _strict_json_loads(_decode_strict_utf8(verify_final_mp.stdout)),
                MARKETPLACE,
                pinned_dst,
            )
            if final_mp_state != 'owned':
                if plugin_mutated or final_plugin_state in {
                    'installed_enabled',
                    'installed_disabled',
                    'present_uninstalled',
                    'conflicting_multiple',
                    'ambiguous',
                }:
                    plugin_in_flight = True
                marketplace_mutated = False
                marketplace_in_flight = final_mp_state != 'absent'
                plugin_mutated = False
                raise RuntimeError(
                    f'Codex marketplace {MARKETPLACE!r} no longer points to {dst_str!r} after installation '
                    f'(observed: {final_mp_state})'
                )
            _validate_install_destination_boundary(
                destination,
                pinned_expected=pinned_dst,
                expected_receipt=effective_receipt,
                pinned_tree_snapshot=locked_tree_snapshot,
            )
            if final_plugin_state != 'installed_enabled':
                raise RuntimeError(
                    f'Codex did not confirm the plugin installed and enabled (observed state: {final_plugin_state})'
                )
            sanitized_receipts = [
                {'marketplace': MARKETPLACE, 'verified': True, 'confirmed_created': mp_add_confirmed},
                {'pluginId': plugin_id, 'verified': True, 'confirmed_created': pl_add_confirmed},
                {
                    'installed': [
                        {
                            'pluginId': plugin_id,
                            'installed': True,
                            'enabled': True,
                        }
                    ]
                },
            ]
            return sanitized_receipts
        except BaseException as exc:
            rb_errors: list[str] = []
            need_mp_rm = False
            need_plugin_rm = False
            mp_owner_state = 'absent'

            if marketplace_mutated or marketplace_in_flight:
                try:
                    chk_mp = _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'], run_kw)
                    mp_owner_state = _classify_marketplace_owner_in_probe(
                        _strict_json_loads(_decode_strict_utf8(chk_mp.stdout)),
                        MARKETPLACE,
                        pinned_dst,
                    )
                    if marketplace_mutated and mp_owner_state == 'owned':
                        need_mp_rm = True
                    elif mp_owner_state != 'absent':
                        rb_errors.append(
                            f'marketplace {MARKETPLACE!r} state after failure is {mp_owner_state} '
                            f'(confirmed_created={marketplace_mutated}); skipping unconfirmed removal'
                        )
                except BaseException as probe_exc:
                    rb_errors.append(f'marketplace-state-probe: {probe_exc}')
                    need_mp_rm = False

            if marketplace_mutated or plugin_mutated or plugin_in_flight:
                try:
                    chk_pl = _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'list', '--json'], run_kw)
                    pl_state = _classify_plugin_state_strict(
                        _strict_json_loads(_decode_strict_utf8(chk_pl.stdout)),
                        plugin_id,
                    )
                    if plugin_mutated and mp_owner_state == 'owned' and pl_state in {
                        'installed_enabled',
                        'installed_disabled',
                    }:
                        need_plugin_rm = True
                    elif pl_state == 'present_uninstalled':
                        if not need_mp_rm:
                            rb_errors.append(
                                f'plugin {plugin_id!r} record remained in state {pl_state!r} with marketplace state '
                                f'{mp_owner_state!r}; manual cleanup required'
                            )
                    elif pl_state != 'absent':
                        need_mp_rm = False
                        need_plugin_rm = False
                        rb_errors.append(
                            f'plugin {plugin_id!r} state is {pl_state} '
                            f'(confirmed_created={plugin_mutated}, mp_owner={mp_owner_state}); manual cleanup required'
                        )
                except BaseException as probe_exc:
                    rb_errors.append(f'plugin-state-probe: {probe_exc}')
                    need_plugin_rm = False
                    need_mp_rm = False

            if need_plugin_rm:
                try:
                    pre_pl_rm_mp = _run_cli_step(
                        exec_runner,
                        [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                        run_kw,
                    )
                    pre_pl_rm_owner = _classify_marketplace_owner_in_probe(
                        _strict_json_loads(_decode_strict_utf8(pre_pl_rm_mp.stdout)),
                        MARKETPLACE,
                        pinned_dst,
                    )
                    if pre_pl_rm_owner != 'owned':
                        need_mp_rm = False
                        rb_errors.append(
                            f'marketplace {MARKETPLACE!r} ownership changed to {pre_pl_rm_owner} before plugin removal; '
                            'skipping unconfirmed plugin and marketplace removal'
                        )
                    else:
                        _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'remove', plugin_id, '--json'], run_kw)
                        post_rm_pl = _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'list', '--json'], run_kw)
                        post_rm_state = _classify_plugin_state_strict(
                            _strict_json_loads(_decode_strict_utf8(post_rm_pl.stdout)),
                            plugin_id,
                        )
                        if post_rm_state not in {'absent', 'present_uninstalled'}:
                            raise RuntimeError(f'plugin remained in state {post_rm_state!r} after plugin remove')
                except BaseException as rb_exc:
                    rb_errors.append(
                        f'plugin remove failed ({rb_exc}); skipping marketplace removal to avoid orphaning plugin'
                    )
                    need_mp_rm = False
            if need_mp_rm:
                try:
                    pre_rm_mp = _run_cli_step(
                        exec_runner,
                        [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                        run_kw,
                    )
                    parsed_pre_rm_mp_1 = _strict_json_loads(_decode_strict_utf8(pre_rm_mp.stdout))
                    pre_rm_owner = _classify_marketplace_owner_in_probe(
                        parsed_pre_rm_mp_1,
                        MARKETPLACE,
                        pinned_dst,
                    )
                    if pre_rm_owner == 'owned':
                        # Codex CLI exposes marketplace and plugin state via separate non-transactional commands
                        # (no atomic CAS flag on `marketplace remove`); bracketing `plugin list` between two
                        # identical `owned` marketplace probes catches both plugin installations during `pre_rm_mp`
                        # and concurrent marketplace rebindings during `pre_rm_pl`.
                        pre_rm_pl = _run_cli_step(
                            exec_runner,
                            [*codex_prefix, 'plugin', 'list', '--json'],
                            run_kw,
                        )
                        pre_rm_pl_state = _classify_plugin_state_strict(
                            _strict_json_loads(_decode_strict_utf8(pre_rm_pl.stdout)),
                            plugin_id,
                        )
                        if pre_rm_pl_state not in {'absent', 'present_uninstalled'}:
                            raise RuntimeError(
                                f'plugin {plugin_id!r} transitioned to state {pre_rm_pl_state!r} before marketplace remove; '
                                'skipping destructive marketplace removal'
                            )
                        pre_rm_mp_2 = _run_cli_step(
                            exec_runner,
                            [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                            run_kw,
                        )
                        parsed_pre_rm_mp_2 = _strict_json_loads(_decode_strict_utf8(pre_rm_mp_2.stdout))
                        pre_rm_owner_2 = _classify_marketplace_owner_in_probe(
                            parsed_pre_rm_mp_2,
                            MARKETPLACE,
                            pinned_dst,
                        )
                        if pre_rm_owner_2 != 'owned' or encode(parsed_pre_rm_mp_2) != encode(parsed_pre_rm_mp_1):
                            raise RuntimeError(
                                f'marketplace {MARKETPLACE!r} state mutated concurrently during rollback verification '
                                f'(owner={pre_rm_owner_2!r}); skipping unconfirmed marketplace removal'
                            )
                        _run_cli_step(exec_runner, [*codex_prefix, 'plugin', 'marketplace', 'remove', MARKETPLACE, '--json'], run_kw)
                        post_rm_mp = _run_cli_step(
                            exec_runner,
                            [*codex_prefix, 'plugin', 'marketplace', 'list', '--json'],
                            run_kw,
                        )
                        post_rm_mp_owner = _classify_marketplace_owner_in_probe(
                            _strict_json_loads(_decode_strict_utf8(post_rm_mp.stdout)),
                            MARKETPLACE,
                            pinned_dst,
                        )
                        if post_rm_mp_owner != 'absent':
                            raise RuntimeError(
                                f'marketplace {MARKETPLACE!r} remained in state {post_rm_mp_owner!r} after marketplace remove'
                            )
                        post_mp_rm_pl = _run_cli_step(
                            exec_runner,
                            [*codex_prefix, 'plugin', 'list', '--json'],
                            run_kw,
                        )
                        final_rb_pl_state = _classify_plugin_state_strict(
                            _strict_json_loads(_decode_strict_utf8(post_mp_rm_pl.stdout)),
                            plugin_id,
                        )
                        if final_rb_pl_state != 'absent':
                            raise RuntimeError(
                                f'plugin {plugin_id!r} record persisted in state {final_rb_pl_state!r} after marketplace remove'
                            )
                    elif pre_rm_owner == 'absent':
                        post_mp_absent_pl = _run_cli_step(
                            exec_runner,
                            [*codex_prefix, 'plugin', 'list', '--json'],
                            run_kw,
                        )
                        absent_mp_pl_state = _classify_plugin_state_strict(
                            _strict_json_loads(_decode_strict_utf8(post_mp_absent_pl.stdout)),
                            plugin_id,
                        )
                        if absent_mp_pl_state != 'absent':
                            raise RuntimeError(
                                f'plugin {plugin_id!r} record persisted in state {absent_mp_pl_state!r} after marketplace disappeared'
                            )
                    else:
                        rb_errors.append(
                            f'marketplace {MARKETPLACE!r} ownership changed to {pre_rm_owner} before removal; skipping unconfirmed removal'
                        )
                except BaseException as rb_exc:
                    rb_errors.append(f'marketplace remove failed: {rb_exc}')
            if rb_errors:
                note = 'Rollback failed (' + '; '.join(rb_errors) + ')'
                setattr(exc, '_rollback_note', note)
                if hasattr(exc, 'add_note'):
                    exc.add_note(note)
            raise


def _non_empty_cli_path(raw: str) -> Path:
    if not raw or not raw.strip() or '\x00' in raw:
        raise argparse.ArgumentTypeError('--output must be a non-empty filesystem path')
    return Path(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=_non_empty_cli_path, help='Persistent marketplace directory; keep after installation')
    parser.add_argument('--install', action='store_true', help='Register and install through Codex CLI')
    args = parser.parse_args()
    try:
        if args.output is not None:
            destination = args.output
            receipt = build(SOURCE, destination)
        else:
            raw_codex_home = os.environ.get('CODEX_HOME')
            if raw_codex_home is not None and raw_codex_home != '':
                if not raw_codex_home.strip():
                    raise ValueError('CODEX_HOME must not be whitespace-only')
                codex_home = Path(raw_codex_home)
            else:
                codex_home = Path.home() / '.codex'
            initial_version = read_manifest(SOURCE)['version']
            destination = codex_home / 'plugins/local' / f'{NAME}-{initial_version}-codex.{ADAPTER_VERSION}'
            receipt = build(SOURCE, destination, expected_version=initial_version)
        resolved_destination = _strip_win_local_verbatim_path(_assert_no_symlink_ancestors(destination).resolve(strict=True))
    except (RuntimeError, ValueError, OSError) as exc:
        raise SystemExit(f'Codex package build failed: {exc}') from None
    result = {'marketplace': MARKETPLACE, 'path': str(resolved_destination),
              'skills': receipt['skills'], 'upstream_version': receipt['upstream_version']}
    if args.install:
        executable = _resolve_trusted_codex_argv()
        if not executable:
            raise SystemExit('Codex CLI is required for --install; the package was built successfully')
        try:
            result['codex_receipts'] = install(
                resolved_destination,
                codex=executable,
                expected_receipt=receipt,
            )
        except _RegistryEntryExistsError as exc:
            raise SystemExit(f'Codex registration preflight blocked: {exc}') from None
        except subprocess.CalledProcessError as exc:
            rb_note = getattr(exc, '_rollback_note', '')
            extra = f' | {rb_note}' if rb_note else ''
            raise SystemExit(
                f'Codex registration failed (exit {exc.returncode}): {_format_stderr_safe(exc.stderr)}{extra}'
            ) from None
        except (RuntimeError, ValueError, OSError) as exc:
            rb_note = getattr(exc, '_rollback_note', '')
            extra = f' | {rb_note}' if rb_note else ''
            raise SystemExit(f'Codex registration failed: {exc}{extra}') from None
    out_bytes = encode(result)
    buf = getattr(sys.stdout, 'buffer', None)
    if buf is not None:
        sys.stdout.flush()
        view = memoryview(out_bytes)
        offset = 0
        while offset < len(view):
            written = buf.write(view[offset:])
            if not written:
                raise OSError('Short write while emitting JSON installation receipt to stdout')
            offset += written
        buf.flush()
    else:
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False), flush=True)


if __name__ == '__main__':
    main()
