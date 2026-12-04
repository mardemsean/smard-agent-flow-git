r"""
Deterministic End-to-End MCP/HTTP Gateway + Tenuo Warrant PoP + Handle-Bound NTFS/POSIX Jail + Pinned SSRF
(protocol/guards/mcp_tenuo_gateway.py).

Remediated guarantees (C11 / R11 + PR #7 Section 4 Gateway Residuals):
1. Mandatory `mcp-session-id` Enforcement (`C11a`):
   - `DeterministicMcpGatewayEngineV3(..., require_session: bool = True)` requires `initialize`
     followed by a bound, non-expired `mcp-session-id` header on every non-`initialize` HTTP request
     (`401` on omission, expiration, or `sub`/`tenuo_holder_pub_hex` mismatch).
2. Warrant-Before-DNS Ordering & Hop-by-Hop Redirect Authorization (`C11b` & `C11c`):
   - Splits pure no-I/O lexical URL validation (`validate_url_syntax_no_io`) from DNS resolution so
     Tenuo Warrant + PoP verification ALWAYS runs BEFORE any DNS query or socket activity.
   - Replaces `ssrfguard.httpx.Client` (whose `_build_redirect_request` broke all `3xx` responses under
     `Policy(max_redirects=0)`) with `httpx.Client(transport=ssrfguard.httpx.SafeTransport(...),
     follow_redirects=False, trust_env=False)` inside an explicit hop-by-hop loop that validates
     every redirect `Location:` against `[*parent_chain, leaf_warrant]` (`warrant.why_denied`)
     BEFORE DNS resolution or TCP connection on every hop (`follow_redirects=True -> 200`, `False -> 302`).
3. Handle-Bound Zero-TOCTOU Filesystem Jail Without 1-to-Many Unicode Scope Conflation (`C11d`):
   - Enforces strict NFC and NFKC normalization in `validate_ntfs_segments_v3` (rejecting compatibility
     ligatures such as `\ufb01`, fullwidth characters, and NFD sequences) WITHOUT applying 1-to-many
     `_ntfs_fold_segment` folding (`straße != strasse`, `ς != σ`, `İ != i`, `ſ != s`).
   - On Windows (`os.name == "nt"`), opens every directory/file handle with `CreateFileW` +
     `FILE_FLAG_OPEN_REPARSE_POINT`, inspects `BY_HANDLE_FILE_INFORMATION` (`!REPARSE_POINT`,
     `nNumberOfLinks == 1` blocking hardlink escapes, matching `dwVolumeSerialNumber`), and checks
     `GetFinalPathNameByHandleW` (`len(act_s) == len(inp_s)` blocking 8.3 shortname expansion);
     writes open with `OPEN_ALWAYS` and `dwShareMode=0`, truncating ONLY after handle verification.
   - On POSIX (`os.name != "nt"`), walks parent directories via `dir_fd` + `O_NOFOLLOW | O_DIRECTORY`
     and opens leaf files with `O_NOFOLLOW` (without `O_TRUNC`), verifying `os.fstat(fd)` (`S_ISREG`,
     `st_nlink == 1`, `st_dev == root_stat.st_dev`) BEFORE reading or `ftruncate(0)`.
4. Bounded Receipt Drain/Acknowledge & Fail-Closed Receipt Verification (`C11e`):
   - Calls `drain_receipts()` + `acknowledge_receipts(len(drained))` inside `self._lock`, asserts
     `receipt_overflows == 0`, verifies `tenuo.verify_receipt` (`outcome == "allow"`, `action == tool_name`,
     `signer_key == enforcer_pub_hex`), and removes all `"allow"` fallback paths.
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Collection, Sequence
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import pathlib
from pathlib import Path
import re
import stat
import sys
import threading
import time
from typing import Any
import unicodedata
from urllib.parse import urljoin, urlsplit
import uuid

import httpx
import jwt
import path_jail
import pathvalidate
import ssrfguard
import ssrfguard.httpx
import tenuo
import tenuo_core
from cryptography.hazmat.primitives.asymmetric import ec
from tenuo.exceptions import ConfigurationError, TenuoError
from tenuo.nonce import NonceStore
from tenuo.receipts import collect_enforcement_receipt

if os.name == "nt":
    import msvcrt

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

MAX_RPC_BYTES = 1_048_576
MAX_ACTIVE_SESSIONS = 256
SESSION_TTL_SECONDS = 900

TOOL_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "ping": frozenset(),
    "read_file": frozenset({"path"}),
    "write_file": frozenset({"path", "content"}),
    "http_fetch": frozenset({"url"}),
}


class GatewaySecurityError(PermissionError):
    """Base deterministic gateway security violation."""


class PathIsolationViolation(GatewaySecurityError):
    """Raised when a path violates lexical, handle-bound, hardlink, or reparse containment."""


class SsrfIsolationViolation(GatewaySecurityError):
    """Raised when a URL or resolved peer violates SSRF policy."""


class JwtAuthenticationViolation(GatewaySecurityError):
    """Raised when session JWT or `mcp-session-id` is missing, malformed, expired, or unbound."""


class WarrantAuthorizationViolation(GatewaySecurityError):
    """Raised when Tenuo Warrant, PoP, redirect hop constraint, or receipt verification fails."""


NTFS_SHORTNAME_SEG_RE = re.compile(
    r"^[a-z0-9_$#@!()'`^&{}%~-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&{}%~-]{1,3})?$",
    re.IGNORECASE,
)
WIN32_RESERVED_STEM_RE = re.compile(
    r"^(?:con|prn|aux|nul|conin\$|conout\$|clock\$|(?:com|lpt)(?:[0-9]|\u00b9|\u00b2|\u00b3))$",
    re.IGNORECASE,
)
NTFS_METADATA_STEM_RE = re.compile(
    r"^\$(?:mft|mftmirr|logfile|volume|attrdef|bitmap|boot|badclus|secure|upcase|extend|quota|objid|reparse)$",
    re.IGNORECASE,
)
PERCENT_ENCODED_TRAP_RE = re.compile(r"(?i)%(?:2e|2f|5c|00|3a|20|7e|25(?:2e|2f|5c|00|3a|20|7e))")
UNICODE_SEPARATOR_HOMOGLYPH_RE = re.compile(r"[\uff0e\u3002\uff61\ufe52\uff0f\uff3c\u2024\u2025\u2026\u2044\u2215\uff1a]")

if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_READ_ATTRIBUTES = 0x0080
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    OPEN_ALWAYS = 4
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    VOLUME_NAME_DOS = 0x0

    class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(BY_HANDLE_FILE_INFORMATION)]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


def strip_win32_verbatim_prefix(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def _is_reserved_or_ntfs_meta_segment(seg: str) -> bool:
    nfkc = unicodedata.normalize("NFKC", seg)
    for variant in (seg, nfkc):
        if hasattr(os.path, "isreserved") and os.path.isreserved(variant):
            return True
        stem = gk._fold_unicode_rego_compatible(variant).split(".", 1)[0].strip(" .")
        if WIN32_RESERVED_STEM_RE.match(stem) or NTFS_METADATA_STEM_RE.match(stem):
            return True
    return False


def validate_ntfs_segments_v3(candidate: str, *, allow_leading_slash: bool = False) -> list[str]:
    """
    Strict lexical & NFC/NFKC segment validator WITHOUT 1-to-many Unicode folding:
    - Rejects non-NFC or non-NFKC strings (blocking ligatures like `U+FB01`, fullwidth chars, NFD).
    - Preserves exact codepoints (`ß` vs `ss`, `ς` vs `σ`, `İ` vs `i`, `ſ` vs `s`) so Tenuo `Subpath`
      never conflates distinct filesystem entries.
    """
    if not isinstance(candidate, str) or not candidate or not candidate.strip():
        raise PathIsolationViolation("Empty or whitespace-only path rejected")
    if "\x00" in candidate or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in candidate):
        raise PathIsolationViolation("Control character or NUL byte rejected")
    if not unicodedata.is_normalized("NFC", candidate) or not unicodedata.is_normalized("NFKC", candidate):
        raise PathIsolationViolation(f"Non-NFC/NFKC compatibility path rejected: {candidate!r}")
    if any(ch in '<>"|?*' for ch in candidate):
        raise PathIsolationViolation(f"Illegal Win32 wildcard/character in path: {candidate!r}")
    if candidate.startswith(("\\\\", "//", "\\??\\")):
        raise PathIsolationViolation(f"UNC, device, or NT verbatim prefix rejected: {candidate!r}")
    if ":" in candidate:
        raise PathIsolationViolation(f"Drive letter or NTFS Alternate Data Stream rejected: {candidate!r}")
    if PERCENT_ENCODED_TRAP_RE.search(candidate):
        raise PathIsolationViolation(f"Percent-encoded traversal/separator token rejected: {candidate!r}")
    if UNICODE_SEPARATOR_HOMOGLYPH_RE.search(candidate):
        raise PathIsolationViolation(f"Unicode dot/slash/colon homoglyph rejected: {candidate!r}")

    norm = candidate.replace("\\", "/")
    if not allow_leading_slash and norm.startswith("/"):
        raise PathIsolationViolation(f"Absolute root path rejected: {candidate!r}")
    if allow_leading_slash and not norm.startswith("/"):
        raise PathIsolationViolation(f"Scope path must start with '/': {candidate!r}")

    stripped = norm[1:] if allow_leading_slash else norm
    if "//" in stripped or not stripped:
        raise PathIsolationViolation(f"Empty path segment rejected: {candidate!r}")

    segments = stripped.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise PathIsolationViolation(f"Traversal or empty segment rejected: {seg!r}")
        if seg.startswith(" ") or seg.endswith((".", " ")):
            raise PathIsolationViolation(f"Win32 leading/trailing dot or space rejected: {seg!r}")
        if _is_reserved_or_ntfs_meta_segment(seg):
            raise PathIsolationViolation(f"Win32 reserved device or NTFS metadata rejected: {seg!r}")
        if NTFS_SHORTNAME_SEG_RE.match(seg):
            raise PathIsolationViolation(f"NTFS 8.3 shortname alias rejected: {seg!r}")
        try:
            pathvalidate.validate_filename(seg, platform="Windows", max_len=255, check_reserved=True)
        except pathvalidate.ValidationError as exc:
            raise PathIsolationViolation(f"pathvalidate rejected segment {seg!r}: {exc}") from exc

    return segments


class NtfsRealpathJailV3:
    """
    Handle-bound cross-platform filesystem jail (`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` on Windows;
    `dir_fd` + `O_NOFOLLOW` on POSIX) blocking TOCTOU swaps, hardlinks (`nlink > 1`), non-regular files,
    8.3 shortname expansion, and 1-to-many Unicode scope conflation.
    """

    def __init__(self, root_dir: Path, *, allow_internal_reparse: bool = False) -> None:
        if root_dir.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(root_dir)):
            raise ValueError(f"Jail root cannot be a symlink or junction: {root_dir}")
        real_root_str = strip_win32_verbatim_prefix(os.path.realpath(root_dir))
        self._root = Path(real_root_str)
        if not self._root.is_dir():
            raise ValueError(f"Jail root must be an existing directory: {self._root}")
        self._allow_internal_reparse = allow_internal_reparse
        self._jail = path_jail.Jail(str(self._root))
        self._root_stat = os.stat(self._root)

        probe_name = f".smard_case_probe_{uuid.uuid4().hex[:8]}_a"
        probe_lo = self._root / probe_name
        probe_hi = self._root / probe_name.upper()
        try:
            probe_lo.write_bytes(b"")
            try:
                self.fs_case_sensitive = not (probe_hi.exists() and os.path.samefile(probe_lo, probe_hi))
            finally:
                probe_lo.unlink(missing_ok=True)
        except OSError:
            self.fs_case_sensitive = os.name != "nt"

        if os.name == "nt":
            h_root, info_root, final_root = self._win32_open_and_inspect(
                self._root,
                access=FILE_READ_ATTRIBUTES,
                share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                disposition=OPEN_EXISTING,
                flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                expect_dir=True,
            )
            _kernel32.CloseHandle(h_root)
            self._root = Path(final_root)
            self._root_vol_serial = info_root.dwVolumeSerialNumber
            self._root_prefix = str(self._root).rstrip("\\/")

    @property
    def root(self) -> Path:
        return self._root

    def _win32_open_and_inspect(
        self,
        target: Path,
        *,
        access: int,
        share: int,
        disposition: int,
        flags: int,
        expect_dir: bool,
    ) -> tuple[int, Any, str]:
        verbatim = "\\\\?\\" + str(target) if not str(target).startswith("\\\\?\\") else str(target)
        h = _kernel32.CreateFileW(verbatim, access, share, None, disposition, flags, None)
        if h == INVALID_HANDLE_VALUE or h is None:
            err = ctypes.get_last_error()
            raise FileNotFoundError(err, f"CreateFileW failed (winerr={err})", str(target))
        try:
            info = BY_HANDLE_FILE_INFORMATION()
            if not _kernel32.GetFileInformationByHandle(h, ctypes.byref(info)):
                raise PathIsolationViolation("GetFileInformationByHandle failed")
            if not self._allow_internal_reparse and (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT):
                raise PathIsolationViolation(f"NTFS reparse point (junction/symlink) rejected on handle: {target.name!r}")
            is_dir = bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            if expect_dir and not is_dir:
                raise PathIsolationViolation(f"Expected directory handle, got non-directory: {target.name!r}")
            if not expect_dir and is_dir:
                raise PathIsolationViolation(f"Expected regular file handle, got directory: {target.name!r}")
            if not expect_dir and info.nNumberOfLinks > 1:
                raise PathIsolationViolation(
                    f"Hardlinked file rejected (nNumberOfLinks={info.nNumberOfLinks}): {target.name!r}"
                )
            buf = ctypes.create_unicode_buffer(4096)
            n = _kernel32.GetFinalPathNameByHandleW(h, buf, 4096, VOLUME_NAME_DOS)
            if n == 0 or n >= 4096:
                raise PathIsolationViolation("GetFinalPathNameByHandleW failed or exceeded buffer")
            final_str = strip_win32_verbatim_prefix(buf.value)
            return h, info, final_str
        except BaseException:
            _kernel32.CloseHandle(h)
            raise

    def _verify_win32_final_path_and_segments(self, final_str: str, info: Any, input_segments: Sequence[str]) -> list[str]:
        if info.dwVolumeSerialNumber != self._root_vol_serial:
            raise PathIsolationViolation("Cross-volume mount escape rejected")
        if final_str != self._root_prefix and not final_str.startswith(self._root_prefix + "\\"):
            raise PathIsolationViolation(f"Handle final path escaped jail root: {final_str!r}")
        rel = final_str[len(self._root_prefix) :].lstrip("\\")
        actual_segs = rel.split("\\") if rel else []
        if len(actual_segs) != len(input_segments):
            raise PathIsolationViolation("Segment depth mismatch after handle resolution")
        for inp_s, act_s in zip(input_segments, actual_segs):
            if NTFS_SHORTNAME_SEG_RE.match(act_s) or _is_reserved_or_ntfs_meta_segment(act_s):
                raise PathIsolationViolation(f"Resolved shortname or reserved segment rejected: {act_s!r}")
            if len(act_s) != len(inp_s):
                raise PathIsolationViolation(f"Kernel alias / 8.3 shortname expansion mismatch: {inp_s!r} -> {act_s!r}")
            if self.fs_case_sensitive and act_s != inp_s:
                raise PathIsolationViolation(f"Case mismatch on case-sensitive filesystem: {inp_s!r} != {act_s!r}")
        return actual_segs

    def _posix_walk_parent_fd(self, segments: Sequence[str], *, create_missing: bool) -> int:
        o_dir = getattr(os, "O_DIRECTORY", 0)
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        cur_fd = os.open(self._root, os.O_RDONLY | o_dir | o_nofollow)
        try:
            st_root = os.fstat(cur_fd)
            if st_root.st_dev != self._root_stat.st_dev or st_root.st_ino != self._root_stat.st_ino:
                raise PathIsolationViolation("Jail root inode/device changed concurrently")
            for seg in segments[:-1]:
                if create_missing:
                    try:
                        os.mkdir(seg, 0o755, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    except OSError as exc:
                        raise PathIsolationViolation(f"Unable to create directory {seg!r}: {exc}") from exc
                try:
                    nxt_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
                except OSError as exc:
                    raise PathIsolationViolation(f"Directory step rejected ({seg!r}): {exc}") from exc
                st_d = os.fstat(nxt_fd)
                if not stat.S_ISDIR(st_d.st_mode) or st_d.st_dev != self._root_stat.st_dev:
                    os.close(nxt_fd)
                    raise PathIsolationViolation(f"Directory step failed S_ISDIR/device check: {seg!r}")
                os.close(cur_fd)
                cur_fd = nxt_fd
            return cur_fd
        except BaseException:
            os.close(cur_fd)
            raise

    def canonicalize_scope_for_warrant(self, scope: str) -> tuple[str, bool]:
        """Canonicalize a Tenuo `Subpath` scope against the live jail filesystem WITHOUT 1-to-many folding."""
        segs = validate_ntfs_segments_v3(scope, allow_leading_slash=True)
        if segs[0] != "workspace":
            raise PathIsolationViolation(f"Scope must start with /workspace: {scope!r}")
        sub_segs = segs[1:]
        resolved_segs: list[str] = []
        cursor = self._root
        for idx, s in enumerate(sub_segs):
            cand = cursor / s
            if os.name == "nt" and cand.exists():
                h, info, final_s = self._win32_open_and_inspect(
                    cand,
                    access=FILE_READ_ATTRIBUTES,
                    share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    disposition=OPEN_EXISTING,
                    flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    expect_dir=True,
                )
                _kernel32.CloseHandle(h)
                act_segs = self._verify_win32_final_path_and_segments(final_s, info, sub_segs[: idx + 1])
                resolved_segs.append(act_segs[-1])
                cursor = Path(final_s)
            else:
                resolved_segs.append(s)
                cursor = cand
        canon = "/workspace" + ("/" + "/".join(resolved_segs) if resolved_segs else "")
        return canon, self.fs_case_sensitive

    def resolve_safe(self, candidate: str) -> tuple[Path, str]:
        """Resolve `candidate` safely inside jail root without 1-to-many Unicode folding."""
        canon_path, segs = self.preflight_for_write(candidate)
        rel_inside = os.sep.join(canon_path.split("/")[2:])
        try:
            jailed_str = strip_win32_verbatim_prefix(self._jail.join(rel_inside))
        except Exception as exc:
            raise PathIsolationViolation(f"path_jail rejected {candidate!r}: {exc}") from exc
        real_target = Path(strip_win32_verbatim_prefix(os.path.realpath(jailed_str)))
        root_str = str(self._root).rstrip("\\/")
        real_str = str(real_target).rstrip("\\/")
        if self.fs_case_sensitive:
            in_root = real_str == root_str or real_str.startswith(root_str + os.sep)
        else:
            in_root = real_str.upper() == root_str.upper() or real_str.upper().startswith(root_str.upper() + os.sep)
        if not in_root or real_target == self._root or len(segs) == 0:
            raise PathIsolationViolation(f"Resolved path escaped jail root: {candidate!r}")
        return real_target, canon_path

    def preflight_and_open_for_read(self, candidate: str) -> tuple[str, Callable[[], tuple[str, str]], Callable[[], None]]:
        """Open verified read-only handle BEFORE Tenuo auth (zero content read until authorized)."""
        segments = validate_ntfs_segments_v3(candidate, allow_leading_slash=False)
        if len("\\".join(segments).encode("utf-8")) > 4096:
            raise PathIsolationViolation("Path exceeds 4096-byte bound")

        if os.name == "nt":
            cursor = self._root
            for idx, seg in enumerate(segments[:-1]):
                cursor = cursor / seg
                try:
                    h_dir, info_dir, final_dir = self._win32_open_and_inspect(
                        cursor,
                        access=FILE_READ_ATTRIBUTES,
                        share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        disposition=OPEN_EXISTING,
                        flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        expect_dir=True,
                    )
                    _kernel32.CloseHandle(h_dir)
                    self._verify_win32_final_path_and_segments(final_dir, info_dir, segments[: idx + 1])
                    cursor = Path(final_dir)
                except FileNotFoundError as exc:
                    raise PathIsolationViolation(f"Directory does not exist: {seg!r}") from exc

            leaf_target = cursor / segments[-1]
            try:
                h_file, info_file, final_file = self._win32_open_and_inspect(
                    leaf_target,
                    access=GENERIC_READ,
                    share=FILE_SHARE_READ,
                    disposition=OPEN_EXISTING,
                    flags=FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    expect_dir=False,
                )
            except FileNotFoundError as exc:
                raise PathIsolationViolation(f"File does not exist: {segments[-1]!r}") from exc

            try:
                actual_segs = self._verify_win32_final_path_and_segments(final_file, info_file, segments)
                fd = msvcrt.open_osfhandle(h_file, os.O_RDONLY)
            except BaseException:
                _kernel32.CloseHandle(h_file)
                raise

            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or st.st_dev != self._root_stat.st_dev:
                os.close(fd)
                raise PathIsolationViolation("Handle failed fstat regular/hardlink/device check")
        else:
            dir_fd = self._posix_walk_parent_fd(segments, create_missing=False)
            try:
                fd = os.open(segments[-1], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
            except OSError as exc:
                raise PathIsolationViolation(f"File open rejected ({segments[-1]!r}): {exc}") from exc
            finally:
                os.close(dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or st.st_dev != self._root_stat.st_dev:
                os.close(fd)
                raise PathIsolationViolation("POSIX handle failed S_ISREG/hardlink/device check")
            actual_segs = list(segments)

        closed = False

        def _close() -> None:
            nonlocal closed
            if not closed:
                closed = True
                os.close(fd)

        def _read() -> tuple[str, str]:
            nonlocal closed
            assert not closed
            closed = True
            with os.fdopen(fd, "r", encoding="utf-8-sig", closefd=True) as fobj:
                text = fobj.read()
            return text, actual_segs[-1]

        return "/workspace/" + "/".join(actual_segs), _read, _close

    def preflight_for_write(self, candidate: str) -> tuple[str, list[str]]:
        """Non-mutating preflight for `write_file` / `resolve_safe` BEFORE Tenuo authorization."""
        segments = validate_ntfs_segments_v3(candidate, allow_leading_slash=False)
        if len("\\".join(segments).encode("utf-8")) > 4096:
            raise PathIsolationViolation("Path exceeds 4096-byte bound")

        if os.name == "nt":
            actual_segs: list[str] = []
            cursor = self._root
            diverged = False
            for idx, seg in enumerate(segments[:-1]):
                cand = cursor / seg
                is_junc = hasattr(os.path, "isjunction") and os.path.isjunction(cand)
                if not self._allow_internal_reparse and (is_junc or cand.is_symlink()):
                    raise PathIsolationViolation(f"NTFS reparse point rejected: {seg!r}")
                if not diverged and cand.exists():
                    h_dir, info_dir, final_dir = self._win32_open_and_inspect(
                        cand,
                        access=FILE_READ_ATTRIBUTES,
                        share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        disposition=OPEN_EXISTING,
                        flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        expect_dir=True,
                    )
                    _kernel32.CloseHandle(h_dir)
                    verified_prefix = self._verify_win32_final_path_and_segments(final_dir, info_dir, segments[: idx + 1])
                    actual_segs.append(verified_prefix[-1])
                    cursor = Path(final_dir)
                else:
                    diverged = True
                    actual_segs.append(seg)
                    cursor = cand

            leaf_cand = cursor / segments[-1]
            is_leaf_junc = hasattr(os.path, "isjunction") and os.path.isjunction(leaf_cand)
            if not self._allow_internal_reparse and (is_leaf_junc or leaf_cand.is_symlink()):
                raise PathIsolationViolation(f"NTFS leaf reparse point rejected: {segments[-1]!r}")
            if not diverged and leaf_cand.exists():
                h_f, info_f, final_f = self._win32_open_and_inspect(
                    leaf_cand,
                    access=FILE_READ_ATTRIBUTES,
                    share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    disposition=OPEN_EXISTING,
                    flags=FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    expect_dir=False,
                )
                _kernel32.CloseHandle(h_f)
                verified_all = self._verify_win32_final_path_and_segments(final_f, info_f, segments)
                actual_segs.append(verified_all[-1])
            else:
                actual_segs.append(segments[-1])
            return "/workspace/" + "/".join(actual_segs), list(segments)

        # POSIX non-mutating walk
        cursor = self._root
        diverged = False
        for seg in segments[:-1]:
            cand = cursor / seg
            if not diverged:
                try:
                    lst = os.lstat(cand)
                except FileNotFoundError:
                    diverged = True
                    cursor = cand
                    continue
                if stat.S_ISLNK(lst.st_mode) and not self._allow_internal_reparse:
                    raise PathIsolationViolation(f"Symlink ancestor rejected: {seg!r}")
                if not stat.S_ISDIR(lst.st_mode) or lst.st_dev != self._root_stat.st_dev:
                    raise PathIsolationViolation(f"Invalid ancestor directory: {seg!r}")
            cursor = cand
        if not diverged:
            leaf_cand = cursor / segments[-1]
            try:
                lst_leaf = os.lstat(leaf_cand)
                if stat.S_ISLNK(lst_leaf.st_mode) and not self._allow_internal_reparse:
                    raise PathIsolationViolation(f"Symlink leaf rejected: {segments[-1]!r}")
                if not stat.S_ISREG(lst_leaf.st_mode) or lst_leaf.st_nlink > 1 or lst_leaf.st_dev != self._root_stat.st_dev:
                    raise PathIsolationViolation(f"Hardlink or non-regular leaf rejected: {segments[-1]!r}")
            except FileNotFoundError:
                pass
        return "/workspace/" + "/".join(segments), list(segments)

    def execute_handle_bound_write(self, segments: Sequence[str], expected_canon_path: str, content: str) -> int:
        """
        Execute handle-bound write AFTER Tenuo authorization & receipt verification:
        NEVER truncates before verifying `!REPARSE_POINT`/`O_NOFOLLOW`, `S_ISREG`, and `nlink == 1`.
        """
        data = content.encode("utf-8")
        if os.name == "nt":
            cursor = self._root
            for idx, seg in enumerate(segments[:-1]):
                cursor = cursor / seg
                if not cursor.exists():
                    cursor.mkdir(exist_ok=True)
                h_dir, info_dir, final_dir = self._win32_open_and_inspect(
                    cursor,
                    access=FILE_READ_ATTRIBUTES,
                    share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    disposition=OPEN_EXISTING,
                    flags=FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    expect_dir=True,
                )
                _kernel32.CloseHandle(h_dir)
                self._verify_win32_final_path_and_segments(final_dir, info_dir, segments[: idx + 1])
                cursor = Path(final_dir)

            leaf_target = cursor / segments[-1]
            h_file, info_file, final_file = self._win32_open_and_inspect(
                leaf_target,
                access=GENERIC_READ | GENERIC_WRITE,
                share=0,
                disposition=OPEN_ALWAYS,
                flags=FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                expect_dir=False,
            )
            try:
                actual_segs = self._verify_win32_final_path_and_segments(final_file, info_file, segments)
                actual_canon = "/workspace/" + "/".join(actual_segs)
                mismatch = (
                    (actual_canon != expected_canon_path)
                    if self.fs_case_sensitive
                    else (actual_canon.upper() != expected_canon_path.upper())
                )
                if mismatch:
                    raise PathIsolationViolation(
                        f"TOCTOU post-open path drift rejected: {actual_canon!r} != {expected_canon_path!r}"
                    )
                fd = msvcrt.open_osfhandle(h_file, os.O_RDWR)
            except BaseException:
                _kernel32.CloseHandle(h_file)
                raise

            with os.fdopen(fd, "wb", closefd=True) as fobj:
                fobj.truncate(0)
                fobj.write(data)
                fobj.flush()
            return len(data)

        dir_fd = self._posix_walk_parent_fd(segments, create_missing=True)
        try:
            fd = os.open(
                segments[-1],
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                0o644,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            raise PathIsolationViolation(f"POSIX write open rejected ({segments[-1]!r}): {exc}") from exc
        finally:
            os.close(dir_fd)

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or st.st_dev != self._root_stat.st_dev:
            os.close(fd)
            raise PathIsolationViolation("POSIX write handle failed S_ISREG/hardlink/device check")
        with os.fdopen(fd, "wb", closefd=True) as fobj:
            fobj.truncate(0)
            fobj.write(data)
            fobj.flush()
        return len(data)


HandleBoundNtfsJailV4 = NtfsRealpathJailV3


INTERNAL_AND_REBINDING_SUFFIXES: tuple[str, ...] = (
    ".localhost", ".internal", ".local", ".svc", ".cluster.local", ".home.arpa",
    ".lan", ".corp", ".intranet", ".localdomain", ".onion", ".invalid",
    ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me",
    ".vcap.me", ".1u.ms", ".rbndr.us",
)


class PinnedSsrfClientV3:
    """
    Fail-closed anti-SSRF HTTP client backed by `ssrfguard.httpx.SafeTransport`:
    - `allowed_hosts=[]` raises `ValueError`.
    - `validate_url_syntax_no_io` performs pure lexical + policy checks with ZERO DNS or socket I/O.
    - `fetch` uses `httpx.Client(transport=SafeTransport(...), follow_redirects=False, trust_env=False)`
      and validates every redirect hop via `per_hop_authorizer` BEFORE DNS resolution or TCP connect.
    """

    def __init__(
        self,
        allowed_hosts: Sequence[str] | None = None,
        *,
        allow_any_public_host: bool = False,
        allowed_ports: Collection[int] = (80, 443),
        max_redirects: int = 3,
        resolver: ssrfguard.Resolver | None = None,
        _explicit_test_loopback_origins: Collection[tuple[str, int]] = (),
    ) -> None:
        if allowed_hosts is not None:
            cleaned = tuple(dict.fromkeys(h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip()))
            if len(cleaned) == 0:
                raise ValueError("ConfigurationError: allowed_hosts=[] is empty; empty allowlist fails closed")
            self._allowed_hosts: frozenset[str] = frozenset(cleaned)
        elif allow_any_public_host:
            self._allowed_hosts = frozenset()
        else:
            raise ValueError("ConfigurationError: must provide non-empty allowed_hosts or explicit allow_any_public_host=True")

        self._max_redirects = int(max_redirects)
        self._loopback_origins = frozenset((h.lower(), int(p)) for h, p in _explicit_test_loopback_origins)
        allowed_nets: tuple[str, ...] = ("127.0.0.1/32",) if self._loopback_origins else ()
        ports_set = set(int(p) for p in allowed_ports)
        for _lh, lp in self._loopback_origins:
            ports_set.add(lp)

        self._policy = ssrfguard.Policy(
            allowed_schemes=frozenset({"http", "https"}),
            allowed_networks=allowed_nets,
            allowed_ports=frozenset(ports_set),
            allowed_hosts=self._allowed_hosts,
            allow_userinfo=False,
            on_partial_block="reject",
            max_redirects=0,
            allow_proxy=False,
        )
        if resolver is None:
            self._resolver = None
        else:
            def _adapted_resolver(
                host: str,
                port: int,
                family: int = 0,
                socktype: int = 0,
                proto: int = 0,
                flags: int = 0,
            ) -> list[Any]:
                import socket as _sock
                try:
                    raw_res = resolver(host, port, family, socktype, proto, flags)
                except TypeError:
                    raw_res = resolver(host, port)
                adapted: list[Any] = []
                for item in raw_res:
                    if isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                        ip_obj = item
                        fam = _sock.AF_INET6 if ip_obj.version == 6 else _sock.AF_INET
                        sockaddr = (str(ip_obj), int(port), 0, 0) if ip_obj.version == 6 else (str(ip_obj), int(port))
                        adapted.append((fam, socktype or _sock.SOCK_STREAM, proto or _sock.IPPROTO_TCP, "", sockaddr))
                    elif hasattr(item, "ip"):
                        ip_obj = ipaddress.ip_address(item.ip)
                        fam = _sock.AF_INET6 if ip_obj.version == 6 else _sock.AF_INET
                        sockaddr = (str(ip_obj), int(port), 0, 0) if ip_obj.version == 6 else (str(ip_obj), int(port))
                        adapted.append((fam, socktype or _sock.SOCK_STREAM, proto or _sock.IPPROTO_TCP, "", sockaddr))
                    else:
                        adapted.append(item)
                return adapted

            self._resolver = _adapted_resolver
        self._tenuo_url_safe = (
            tenuo.UrlSafe(allow_domains=sorted(self._allowed_hosts))
            if self._allowed_hosts
            else tenuo.UrlSafe()
        )
        self.decisions: list[ssrfguard.Decision] = []

    def validate_url_syntax_no_io(self, raw_url: str) -> str:
        """Pure lexical & policy check with ZERO DNS resolution and ZERO socket I/O."""
        if not isinstance(raw_url, str) or not raw_url:
            raise SsrfIsolationViolation("Empty or non-string URL")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 0x7F for ch in raw_url):
            raise SsrfIsolationViolation(f"Control/whitespace character in URL: {raw_url!r}")

        parts = urlsplit(raw_url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise SsrfIsolationViolation(f"Disallowed scheme: {parts.scheme!r}")
        if not parts.hostname:
            raise SsrfIsolationViolation("Missing URL hostname")
        if "\\" in (parts.netloc or "") or "@" in (parts.netloc or ""):
            raise SsrfIsolationViolation("Authority spoofing character in netloc")

        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
        host_clean = parts.hostname.strip("[]").rstrip(".").lower()
        is_explicit_test = (host_clean, port) in self._loopback_origins

        if not is_explicit_test:
            if self._loopback_origins:
                try:
                    if ipaddress.ip_address(host_clean).is_loopback:
                        raise SsrfIsolationViolation(f"Unapproved loopback origin {host_clean}:{port} blocked pre-connect")
                except ValueError:
                    pass
            if ":" not in host_clean:
                try:
                    ipaddress.IPv4Address(host_clean)
                    is_v4_lit = True
                except ValueError:
                    is_v4_lit = False
                if not is_v4_lit:
                    if host_clean == "localhost" or "." not in host_clean:
                        raise SsrfIsolationViolation(f"Single-label or loopback host blocked: {host_clean!r}")
                    if any(host_clean.endswith(suf) for suf in INTERNAL_AND_REBINDING_SUFFIXES):
                        raise SsrfIsolationViolation(f"Internal/rebinding TLD blocked: {host_clean!r}")
            if not self._tenuo_url_safe.is_safe(raw_url):
                raise SsrfIsolationViolation(f"tenuo.UrlSafe blocked URL: {raw_url!r}")

        try:
            self._policy.check_url(raw_url, observer=self.decisions.append)
        except ssrfguard.SSRFGuardError as exc:
            raise SsrfIsolationViolation(f"ssrfguard URL policy blocked URL: {exc}") from exc
        return raw_url

    def _resolve_and_verify_url(self, raw_url: str) -> None:
        target = self._policy.check_url(raw_url, observer=self.decisions.append)
        try:
            addrs = ssrfguard.resolve(target, policy=self._policy, resolver=self._resolver)
        except (ssrfguard.SSRFGuardError, OSError) as exc:
            raise SsrfIsolationViolation(f"ssrfguard preflight/resolve blocked URL: {exc}") from exc

        if not addrs:
            raise SsrfIsolationViolation("No permitted addresses resolved")
        parts = urlsplit(raw_url)
        scheme = parts.scheme.lower()
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
        host_clean = (parts.hostname or "").strip("[]").rstrip(".").lower()
        if self._loopback_origins and (host_clean, port) not in self._loopback_origins and any(a.ip.is_loopback for a in addrs):
            raise SsrfIsolationViolation(f"Resolved loopback address for unapproved origin {host_clean}:{port}")

    def preflight_validate_url(self, raw_url: str) -> str:
        self.validate_url_syntax_no_io(raw_url)
        self._resolve_and_verify_url(raw_url)
        return raw_url

    def fetch(
        self,
        url: str,
        *,
        timeout: float = 5.0,
        follow_redirects: bool = True,
        per_hop_authorizer: Callable[[str], None] | None = None,
    ) -> httpx.Response:
        """Execute IP-pinned HTTP GET hop-by-hop with pre-DNS per-hop warrant & SSRF validation."""
        current_url = url
        hops = 0
        transport = ssrfguard.httpx.SafeTransport(
            policy=self._policy,
            resolver=self._resolver,
            observer=self.decisions.append,
            trust_env=False,
        )
        try:
            with httpx.Client(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout,
            ) as client:
                while True:
                    self.validate_url_syntax_no_io(current_url)
                    if per_hop_authorizer is not None:
                        per_hop_authorizer(current_url)
                    self._resolve_and_verify_url(current_url)
                    resp = client.get(current_url)
                    if not follow_redirects or resp.status_code not in (301, 302, 303, 307, 308):
                        return resp
                    loc = resp.headers.get("Location")
                    if not loc:
                        return resp
                    hops += 1
                    if hops > self._max_redirects:
                        raise SsrfIsolationViolation(f"Exceeded max_redirects={self._max_redirects}")
                    current_url = urljoin(current_url, loc)
        except ssrfguard.SSRFGuardError as exc:
            raise SsrfIsolationViolation(f"ssrfguard transport blocked request: {exc}") from exc


def enforce_warrant_chain_url_hop(warrant_stack: Sequence[tenuo.Warrant], hop_url: str) -> None:
    """Verify EVERY warrant in `[*parent_chain, leaf_warrant]` authorizes `http_fetch(url=hop_url)`."""
    for idx, w in enumerate(warrant_stack):
        if w.is_expired():
            raise WarrantAuthorizationViolation(f"Warrant at depth {idx} expired during redirect hop")
        wd = w.why_denied("http_fetch", {"url": hop_url})
        if wd.denied:
            raise WarrantAuthorizationViolation(
                f"Redirect hop blocked by warrant constraint ({wd.deny_code} on {wd.field}): {hop_url!r}"
            )


@dataclass(frozen=True)
class GatewayIssuerBundle:
    jwt_issuer: str
    jwt_audience: str
    jwt_ec_private_key: ec.EllipticCurvePrivateKey
    operator_tenuo_key: tenuo.SigningKey
    enforcer_tenuo_key: tenuo.SigningKey
    root_warrant: tenuo.Warrant

    def mint_session_jwt(
        self,
        *,
        subject: str,
        role: str,
        holder_public_key: tenuo.PublicKey,
        ttl_seconds: int = 300,
        audience: str | None = None,
        issuer: str | None = None,
        signing_key: ec.EllipticCurvePrivateKey | None = None,
    ) -> str:
        now = int(time.time())
        claims = {
            "iss": issuer or self.jwt_issuer,
            "aud": audience or self.jwt_audience,
            "sub": subject,
            "role": role,
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": uuid.uuid4().hex,
            "cnf": {"tenuo_holder_pub_hex": holder_public_key.to_bytes().hex()},
        }
        return jwt.encode(
            claims,
            signing_key or self.jwt_ec_private_key,
            algorithm="ES256",
            headers={"kid": "smard-mcp-es256-v3"},
        )

    def grant_subagent_bound_warrant(
        self,
        *,
        holder_key: tenuo.SigningKey,
        ntfs_subpath_scope: str = "/workspace/src",
        allow_write: bool = False,
        allowed_url_domains: Sequence[str] = (),
        ttl_seconds: int = 120,
        case_sensitive: bool | None = None,
    ) -> tuple[tenuo.BoundWarrant, list[tenuo.Warrant]]:
        segs = validate_ntfs_segments_v3(ntfs_subpath_scope, allow_leading_slash=True)
        canon_scope = "/" + "/".join(segs)
        eff_cs = (os.name != "nt") if case_sensitive is None else bool(case_sensitive)

        gb = (
            self.root_warrant.grant_builder()
            .capability("ping")
            .capability(
                "read_file",
                path=tenuo.Subpath(canon_scope, case_sensitive=eff_cs, allow_equal=True),
            )
        )
        if allow_write:
            gb = gb.capability(
                "write_file",
                path=tenuo.Subpath(canon_scope, case_sensitive=eff_cs, allow_equal=True),
                content=tenuo.Wildcard(),
            )
        if allowed_url_domains:
            gb = gb.capability("http_fetch", url=tenuo.UrlSafe(allow_domains=list(allowed_url_domains)))

        leaf_w, _ = (
            gb.holder(holder_key.public_key)
            .intent(f"mcp-v3:{canon_scope}")
            .ttl(ttl_seconds)
            .grant_with_receipt(self.operator_tenuo_key)
        )
        bound = tenuo.BoundWarrant(leaf_w, holder_key, trusted_roots=[self.operator_tenuo_key.public_key])
        return bound, [self.root_warrant]


def build_tenuo_mcp_headers(
    bound_warrant: tenuo.BoundWarrant,
    tool_name: str,
    tool_args: dict[str, Any],
    *,
    warrant_chain: Sequence[tenuo.Warrant] = (),
) -> dict[str, str]:
    pop_sig = bytes(bound_warrant.warrant.sign(bound_warrant._key, tool_name, tool_args, int(time.time())))
    pop_b64 = base64.b64encode(pop_sig).decode("ascii")
    stack = [*warrant_chain, bound_warrant.warrant]
    warrant_b64 = tenuo_core.encode_warrant_stack(stack) if warrant_chain else bound_warrant.warrant.to_base64()
    return {"X-Tenuo-Warrant": warrant_b64, "X-Tenuo-PoP": pop_b64}


class DeterministicMcpGatewayEngineV3:
    """Core deterministic PEP combining ES256 JWT + Session Binding + BoundWarrant PoP + Handle-Bound Jail + Pinned SSRF."""

    def __init__(
        self,
        *,
        jail_root: Path,
        ssrf_client: PinnedSsrfClientV3,
        jwt_public_key: ec.EllipticCurvePublicKey,
        jwt_issuer: str = "https://mcp.smard.local",
        jwt_audience: str = "smard-mcp-gateway-v3",
        trusted_tenuo_roots: Sequence[tenuo.PublicKey],
        enforcer_key: tenuo.SigningKey,
        require_session: bool = True,
        receipt_maxsize: int = 4096,
    ) -> None:
        self.ntfs_jail = NtfsRealpathJailV3(jail_root, allow_internal_reparse=False)
        self.ssrf_client = ssrf_client
        self._jwt_pub = jwt_public_key
        self._jwt_issuer = jwt_issuer
        self._jwt_audience = jwt_audience
        self._trusted_roots = list(trusted_tenuo_roots)
        self._enforcer_pub_hex = enforcer_key.public_key.to_bytes().hex().lower()
        self.require_session = require_session
        self.runtime = tenuo.Runtime(
            identity=tenuo.HolderIdentity(enforcer_key),
            trusted_roots=self._trusted_roots,
            receipts="collect",
            receipt_maxsize=max(16, int(receipt_maxsize)),
        )
        self.nonce_store = NonceStore(ttl_seconds=600)
        self._dummy_verify_key = tenuo.SigningKey.generate()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def register_or_verify_session(self, claims: dict[str, Any], session_id: str | None, *, is_init: bool = False) -> str:
        now = time.time()
        sub = str(claims["sub"])
        holder_hex = str(claims["cnf"]["tenuo_holder_pub_hex"]).lower()
        with self._lock:
            expired = [sid for sid, meta in self._sessions.items() if meta["exp"] <= now]
            for sid in expired:
                del self._sessions[sid]
            if is_init:
                if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
                    oldest_sid = min(self._sessions, key=lambda k: self._sessions[k]["exp"])
                    del self._sessions[oldest_sid]
                new_sid = uuid.uuid4().hex
                self._sessions[new_sid] = {"sub": sub, "holder_hex": holder_hex, "exp": now + SESSION_TTL_SECONDS}
                return new_sid
            if not session_id or session_id not in self._sessions:
                raise JwtAuthenticationViolation("Missing or expired mcp-session-id")
            meta = self._sessions[session_id]
            if meta["sub"] != sub or meta["holder_hex"] != holder_hex:
                raise JwtAuthenticationViolation("Session fixation / holder mismatch on mcp-session-id")
            return session_id

    def authenticate_jwt(self, auth_header: str | None) -> dict[str, Any]:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise JwtAuthenticationViolation("Missing Bearer JWT header")
        token = auth_header[len("Bearer ") :].strip()
        if not token:
            raise JwtAuthenticationViolation("Empty Bearer JWT token")
        try:
            claims = jwt.decode(
                token,
                self._jwt_pub,
                algorithms=["ES256"],
                issuer=self._jwt_issuer,
                audience=self._jwt_audience,
                options={"require": ["iss", "aud", "sub", "role", "exp", "iat", "jti", "cnf"]},
            )
        except jwt.PyJWTError as exc:
            raise JwtAuthenticationViolation(f"JWT verification failed: {exc}") from exc

        if claims.get("role") not in ("explorer", "implementer"):
            raise JwtAuthenticationViolation(f"Unauthorized JWT role: {claims.get('role')!r}")
        cnf = claims.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("tenuo_holder_pub_hex"), str):
            raise JwtAuthenticationViolation("Missing cnf.tenuo_holder_pub_hex holder binding in JWT")
        return claims

    def _decode_and_bind_warrant_headers(
        self,
        jwt_claims: dict[str, Any],
        warrant_hdr: str | None,
        pop_hdr: str | None,
    ) -> tuple[tenuo.Warrant, list[tenuo.Warrant], bytes]:
        if not warrant_hdr or not warrant_hdr.strip():
            raise WarrantAuthorizationViolation("Missing mandatory Tenuo warrant token")
        if not pop_hdr or not pop_hdr.strip():
            raise WarrantAuthorizationViolation("Missing mandatory Tenuo PoP signature")
        try:
            pop_bytes = base64.b64decode(pop_hdr, validate=True)
        except Exception as exc:
            raise WarrantAuthorizationViolation(f"Malformed base64 PoP: {exc}") from exc
        if not pop_bytes:
            raise WarrantAuthorizationViolation("Empty PoP signature bytes")

        try:
            stack = list(tenuo_core.decode_warrant_stack_base64(warrant_hdr.strip()))
        except Exception:
            try:
                stack = [tenuo.Warrant.from_base64(warrant_hdr.strip())]
            except Exception as exc:
                raise WarrantAuthorizationViolation(f"Invalid warrant token: {exc}") from exc
        if not stack:
            raise WarrantAuthorizationViolation("Decoded warrant stack is empty")

        leaf = stack[-1]
        parents = stack[:-1]
        expected_holder_hex = jwt_claims["cnf"]["tenuo_holder_pub_hex"].lower()
        actual_holder_hex = leaf.authorized_holder.to_bytes().hex().lower()
        if actual_holder_hex != expected_holder_hex:
            raise WarrantAuthorizationViolation(
                "Session-to-Warrant binding mismatch: leaf warrant authorized_holder != jwt.cnf.tenuo_holder_pub_hex"
            )
        return leaf, parents, pop_bytes

    def authorize_and_execute_tool(
        self,
        *,
        jwt_claims: dict[str, Any],
        tool_name: str,
        wire_args: dict[str, Any],
        warrant_hdr: str | None,
        pop_hdr: str | None,
    ) -> tuple[dict[str, Any], Any]:
        if not isinstance(wire_args, dict):
            raise WarrantAuthorizationViolation("Tool arguments must be a JSON object")
        if tool_name not in TOOL_ALLOWED_KEYS:
            raise WarrantAuthorizationViolation(f"Unknown or unsupported tool: {tool_name!r}")

        extra_keys = set(wire_args.keys()) - TOOL_ALLOWED_KEYS[tool_name]
        if extra_keys:
            raise WarrantAuthorizationViolation(f"Unexpected arguments for {tool_name}: {sorted(extra_keys)}")

        leaf_warrant, parent_chain, pop_bytes = self._decode_and_bind_warrant_headers(
            jwt_claims, warrant_hdr, pop_hdr
        )

        role = jwt_claims["role"]
        allowed_role_tools = (
            ("ping", "read_file", "http_fetch")
            if role == "explorer"
            else ("ping", "read_file", "write_file", "http_fetch")
        )

        constraint_args = dict(wire_args)
        read_fn: Callable[[], tuple[str, str]] | None = None
        close_read_fn: Callable[[], None] | None = None
        write_segments: list[str] | None = None
        write_canon_path: str | None = None
        preflight_violation: GatewaySecurityError | None = None

        try:
            if tool_name == "read_file":
                raw_p = wire_args.get("path")
                if not isinstance(raw_p, str):
                    constraint_args["path"] = "/__ntfs_violation__/non_string"
                    preflight_violation = PathIsolationViolation("Non-string path argument")
                else:
                    try:
                        canon_tenuo_path, read_fn, close_read_fn = self.ntfs_jail.preflight_and_open_for_read(raw_p)
                        constraint_args["path"] = canon_tenuo_path
                    except PathIsolationViolation as exc:
                        digest = hashlib.sha256(raw_p.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
                        constraint_args["path"] = f"/__ntfs_violation__/{digest}"
                        preflight_violation = exc
            elif tool_name == "write_file":
                raw_p = wire_args.get("path")
                if not isinstance(raw_p, str):
                    constraint_args["path"] = "/__ntfs_violation__/non_string"
                    preflight_violation = PathIsolationViolation("Non-string path argument")
                elif not isinstance(wire_args.get("content"), str):
                    constraint_args["path"] = "/__ntfs_violation__/non_string_content"
                    preflight_violation = WarrantAuthorizationViolation("write_file requires string 'content'")
                else:
                    try:
                        write_canon_path, write_segments = self.ntfs_jail.preflight_for_write(raw_p)
                        constraint_args["path"] = write_canon_path
                    except PathIsolationViolation as exc:
                        digest = hashlib.sha256(raw_p.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
                        constraint_args["path"] = f"/__ntfs_violation__/{digest}"
                        preflight_violation = exc
            elif tool_name == "http_fetch":
                raw_u = wire_args.get("url")
                if not isinstance(raw_u, str):
                    constraint_args["url"] = "http://127.0.0.1/__non_string_url__"
                    preflight_violation = SsrfIsolationViolation("Non-string URL argument")
                else:
                    try:
                        # Pure lexical & policy check — ZERO DNS query BEFORE Tenuo Warrant/PoP!
                        self.ssrf_client.validate_url_syntax_no_io(raw_u)
                        constraint_args["url"] = raw_u
                    except SsrfIsolationViolation as exc:
                        constraint_args["url"] = "http://127.0.0.1/__ssrf_blocked__"
                        preflight_violation = exc

            verify_bound = tenuo.BoundWarrant(leaf_warrant, self._dummy_verify_key, trusted_roots=self._trusted_roots)
            with self._lock:
                # Drain any leftover receipts before enforcement so this call's receipt is unambiguous
                stale = self.runtime.drain_receipts()
                if stale:
                    self.runtime.acknowledge_receipts(len(stale))
                overflow_before = self.runtime.receipt_overflows
                authorizer = self.runtime.authorizer()
                try:
                    with self.runtime.bind():
                        enf_res = tenuo.enforce_tool_call(
                            tool_name,
                            wire_args,
                            verify_bound,
                            pop_args=wire_args,
                            constraint_args=constraint_args,
                            allowed_tools=list(allowed_role_tools),
                            verify_mode="verify",
                            precomputed_signature=pop_bytes,
                            authorizer=authorizer,
                            warrant_chain=parent_chain,
                            nonce_store=self.nonce_store,
                            verify_replay=True,
                        )
                        collect_enforcement_receipt(enf_res, runtime=self.runtime)
                except (ConfigurationError, TenuoError) as exc:
                    raise WarrantAuthorizationViolation(f"Tenuo verification error: {exc}") from exc

                drained = self.runtime.drain_receipts()
                if drained:
                    self.runtime.acknowledge_receipts(len(drained))
                overflow_after = self.runtime.receipt_overflows

            if not enf_res.allowed:
                reason = str(preflight_violation) if preflight_violation else (enf_res.denial_reason or "denied")
                raise WarrantAuthorizationViolation(f"Tenuo denied {tool_name} ({enf_res.error_type}): {reason}")
            if preflight_violation is not None:
                raise preflight_violation

            # Fail-closed receipt verification: zero `"allow"` fallback!
            if overflow_after > overflow_before or len(drained) != 1:
                raise WarrantAuthorizationViolation("ERR_MISSING_OR_OVERFLOWED_TENUO_RECEIPT")
            try:
                verified_receipt = tenuo.verify_receipt(drained[-1])
            except Exception as exc:
                raise WarrantAuthorizationViolation(f"ERR_INVALID_TENUO_RECEIPT_SIGNATURE: {exc}") from exc

            r_outcome = str(getattr(verified_receipt, "outcome", ""))
            r_action = str(getattr(verified_receipt, "action", ""))
            r_signer = getattr(verified_receipt, "signer_key", None)
            r_signer_hex = (
                r_signer.to_bytes().hex().lower()
                if hasattr(r_signer, "to_bytes")
                else (bytes(r_signer).hex().lower() if isinstance(r_signer, (bytes, bytearray)) else str(r_signer or "").lower())
            )
            if r_outcome != "allow" or r_action != tool_name or (r_signer_hex and r_signer_hex != self._enforcer_pub_hex):
                raise WarrantAuthorizationViolation(
                    f"ERR_TENUO_RECEIPT_INVARIANT_MISMATCH: outcome={r_outcome!r}, action={r_action!r}"
                )

            if tool_name == "ping":
                return {"tool": "ping", "pong": True}, verified_receipt
            if tool_name == "read_file":
                assert read_fn is not None
                text, resolved_name = read_fn()
                return {"tool": "read_file", "content": text, "resolved_name": resolved_name}, verified_receipt
            if tool_name == "write_file":
                assert write_segments is not None and write_canon_path is not None
                content_val = str(wire_args["content"])
                n_bytes = self.ntfs_jail.execute_handle_bound_write(write_segments, write_canon_path, content_val)
                return {"tool": "write_file", "bytes_written": n_bytes}, verified_receipt
            if tool_name == "http_fetch":
                warrant_stack = [*parent_chain, leaf_warrant]
                resp = self.ssrf_client.fetch(
                    str(wire_args["url"]),
                    per_hop_authorizer=lambda hop_u: enforce_warrant_chain_url_hop(warrant_stack, hop_u),
                )
                return {"tool": "http_fetch", "status_code": resp.status_code, "body": resp.text}, verified_receipt

            raise WarrantAuthorizationViolation(f"Unsupported tool: {tool_name!r}")
        finally:
            if close_read_fn is not None:
                close_read_fn()


class LiveMcpGatewayServerV3:
    """Real multi-threaded HTTP MCP JSON-RPC 2.0 gateway bound to `127.0.0.1:0` (zero mocks)."""

    def __init__(self, engine: DeterministicMcpGatewayEngineV3) -> None:
        self.engine = engine
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def mcp_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def __enter__(self) -> "LiveMcpGatewayServerV3":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        engine = self.engine

        class McpHttpHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                if self.path != "/mcp":
                    self._send_json(404, {"error": "not_found"})
                    return
                try:
                    claims = engine.authenticate_jwt(self.headers.get("Authorization"))
                except JwtAuthenticationViolation as exc:
                    self._send_json(401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}})
                    return

                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid Content-Length"}})
                    return
                if length <= 0 or length > MAX_RPC_BYTES:
                    self._send_json(413, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Payload exceeds MAX_RPC_BYTES"}})
                    return

                raw_body = self.rfile.read(length)
                try:
                    rpc = gk.strict_loads_json_bytes(raw_body)
                except Exception as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Wire parse error: {exc}"}})
                    return

                if not isinstance(rpc, dict) or rpc.get("jsonrpc") != "2.0":
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0"}})
                    return

                req_id = rpc.get("id")
                method = rpc.get("method")
                raw_params = rpc.get("params", {})
                if not isinstance(raw_params, dict):
                    self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: expected JSON object"}})
                    return
                params = raw_params

                if method == "initialize":
                    sid = engine.register_or_verify_session(claims, None, is_init=True)
                    self._send_json(
                        200,
                        {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-03-26", "sessionId": sid}},
                        extra_headers={"mcp-session-id": sid},
                    )
                    return

                hdr_sid = self.headers.get("mcp-session-id")
                if engine.require_session or hdr_sid is not None:
                    try:
                        engine.register_or_verify_session(claims, hdr_sid, is_init=False)
                    except JwtAuthenticationViolation as exc:
                        self._send_json(401, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}})
                        return

                if method != "tools/call":
                    self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
                    return

                tool_name = str(params.get("name", ""))
                wire_args = params.get("arguments", {})
                if not isinstance(wire_args, dict):
                    self._send_json(403, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Tool arguments must be a JSON object"}})
                    return

                meta_obj = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
                nested_tenuo = meta_obj.get("tenuo") if isinstance(meta_obj.get("tenuo"), dict) else {}
                warrant_tok = (
                    self.headers.get("X-Tenuo-Warrant")
                    or meta_obj.get("tenuo_warrant")
                    or nested_tenuo.get("warrant")
                )
                pop_tok = (
                    self.headers.get("X-Tenuo-PoP")
                    or meta_obj.get("tenuo_pop")
                    or nested_tenuo.get("signature")
                    or nested_tenuo.get("pop")
                )

                try:
                    result_obj, verified_receipt = engine.authorize_and_execute_tool(
                        jwt_claims=claims,
                        tool_name=tool_name,
                        wire_args=wire_args,
                        warrant_hdr=warrant_tok,
                        pop_hdr=pop_tok,
                    )
                    self._send_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {**result_obj, "receiptOutcome": str(verified_receipt.outcome)},
                        },
                    )
                except GatewaySecurityError as exc:
                    self._send_json(
                        403,
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": str(exc)}},
                    )
                except Exception as exc:
                    self._send_json(
                        500,
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal gateway error: {exc}"}},
                    )

        return McpHttpHandler
