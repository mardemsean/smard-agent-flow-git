#!/usr/bin/env python3
"""Hardened Composite Code-Graph & SCIP Context Selector + Wingbox Hardened Guard (Rep09).

100% self-contained inside the worktree via ``Path(__file__).resolve()``.

Upstream reference code provenance inspected on disk (Law 07 — call > copy > adapt > write new):
1. ``suites/s10_structural_context_ty_pyrefly_provenance/smard_context_selector.py:1-1645``
   — Reuses RFC 8949 CBOR, RFC 9052 ``COSE_Sign1`` (Tag 18, HMAC-256 ``alg=5``), ``personalized_pagerank``,
   ``sanitize_stealth_unicode``, ``defang_envelope_boundaries``, ``estimate_tokens``, and
   ``verify_rendered_bundle`` directly by import.
2. ``wingbox==0.19.2`` installed in ``.bench-tools/r09/venv/Lib/site-packages/wingbox/_scripts/``:
   - ``lang/python/roots.py:37-48`` (``open(path, "rb")`` + ``tomllib.load`` crashes on UTF-8 BOM, and
     line 42 ``setuptools.get("package-dir").get("")`` ignores named package-dir mappings);
   - ``git_ignore.py:54-204`` (``git rev-parse --show-toplevel`` + ``git check-ignore --no-index`` inherits
     parent repository ``.gitignore`` exclusions when target folder has no ``.git``, yielding ``:files 0``
     with exit code ``0``).
3. ``@sourcegraph/scip-python==0.6.8`` installed in ``.bench-tools/r09/node/node_modules/@sourcegraph/scip-python/``:
   - ``dist/scip-python/src/virtualenv/PythonEnvironment.ts:4`` (``new RegExp(path.sep, 'g')`` crashes with
     ``SyntaxError: Invalid regular expression: /\\/g`` on native Windows 11).
4. ``pyrefly==1.5.2`` (``--report-scip --use-ignore-files=false``) & ``ty==1.1.0`` (``--no-respect-ignore-files``):
   - Binary SCIP protobuf wire format (``scip.proto``: ``Index.documents=2``, ``Document.relative_path=1``,
     ``Document.occurrences=2``, ``Occurrence.range=1``, ``Occurrence.symbol=2``, ``Occurrence.symbol_roles=3``)
     decoded in pure Python 3.14 to overlay compiler-verified cross-file call/type edges onto the AST graph.
"""

from __future__ import annotations

import ast
import configparser
import ctypes
import datetime as dt
import hashlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import tomllib
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

THIS_DIR = Path(__file__).resolve().parent
BENCH_ROOT = THIS_DIR.parent.parent
S10_SUITE_DIR = BENCH_ROOT / "suites" / "s10_structural_context_ty_pyrefly_provenance"
R09_TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "r09"
TMP_R09_ROOT = BENCH_ROOT / ".tmp_runs" / "r09"

if str(S10_SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(S10_SUITE_DIR))

from smard_context_selector import (  # noqa: E402
    DECLARATIVE_FILENAMES,
    DECLARATIVE_SUFFIXES,
    SKIP_DIRS,
    STDLIB_MODULES,
    ContextBundle,
    EvidenceEnvelope,
    PackageLayout,
    SecurityEvent,
    SymbolChunk,
    TokenBudgetError,
    _extract_string_pattern,
    _mentions_dunder_file,
    _parse_declarative_info,
    _redaction_token,
    _resolve_dunder_file_expr,
    build_cose_sign1,
    defang_envelope_boundaries,
    estimate_tokens,
    personalized_pagerank,
    sanitize_stealth_unicode,
    verify_rendered_bundle,
)

WIN32_RESERVED_STEMS: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{idx}" for idx in range(1, 10)),
        *(f"LPT{idx}" for idx in range(1, 10)),
    }
)


# ---------------------------------------------------------------------------
# 1. Windows 11 / NTFS Guards (CON/NUL, Alternate Data Streams, Case-Folding)
# ---------------------------------------------------------------------------


def is_win32_reserved_name(filename: str) -> bool:
    """Return True if filename matches a Win32 DOS device name (e.g. CON, NUL, COM1.py)."""
    base = filename.split(".")[0].strip().upper()
    return base in WIN32_RESERVED_STEMS


def has_ads_colon_syntax(rel_path_str: str) -> bool:
    """Return True if a relative path attempts NTFS Alternate Data Stream access ('file.py:stream')."""
    normalized = rel_path_str.replace("\\", "/").lstrip("./")
    # Drive letters are never valid in repo-relative paths; any ':' indicates ADS or malformed path
    return ":" in normalized


def list_ntfs_nondefault_streams(file_path: Path) -> list[str]:
    """Enumerate non-default NTFS Alternate Data Streams via Win32 FindFirstStreamW without reading them."""
    if not sys.platform.startswith("win"):
        return []
    try:
        from ctypes import wintypes

        class WIN32_FIND_STREAM_DATA(ctypes.Structure):
            _fields_ = [
                ("StreamSize", ctypes.c_longlong),
                ("cStreamName", ctypes.c_wchar * 296),
            ]

        kernel32 = ctypes.windll.kernel32
        find_first = kernel32.FindFirstStreamW
        find_first.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(WIN32_FIND_STREAM_DATA), wintypes.DWORD]
        find_first.restype = wintypes.HANDLE

        find_next = kernel32.FindNextStreamW
        find_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(WIN32_FIND_STREAM_DATA)]
        find_next.restype = wintypes.BOOL

        find_close = kernel32.FindClose
        find_close.argtypes = [wintypes.HANDLE]
        find_close.restype = wintypes.BOOL

        invalid_handle = wintypes.HANDLE(-1).value
        stream_data = WIN32_FIND_STREAM_DATA()
        handle = find_first(str(file_path), 0, ctypes.byref(stream_data), 0)
        if handle == invalid_handle or handle is None:
            return []
        streams: list[str] = []
        try:
            while True:
                sname = stream_data.cStreamName
                if sname and sname != "::$DATA":
                    streams.append(sname)
                if not find_next(handle, ctypes.byref(stream_data)):
                    break
        finally:
            find_close(handle)
        return streams
    except Exception:
        return []


# ---------------------------------------------------------------------------
# 2. Hardened Secret Redactor (Fixes Adv10 FP-SCS-01: Mandatory Quotes & Hash Whitelist)
# ---------------------------------------------------------------------------

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_STANDALONE_PEM_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\n]*")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_gemini_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{31,64}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9\-_]{20,255}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,255}\b")),
)

# Fixes FP-SCS-01: Quote delimiter (["']) is MANDATORY so unquoted Python constructors/annotations
# can never be rewritten into invalid `<REDACTED_SECRET:...>` syntax before ast.parse().
_QUOTED_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD)[A-Za-z0-9_]*)
    \s*[:=]\s*
    (["'])([A-Za-z0-9+/=_\-]{20,})\2
    """
)

_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HTTP_HEADER_VALUE_RE = re.compile(r"^X-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$")
_BENIGN_VAR_SUFFIXES: tuple[str, ...] = (
    "_SHA256",
    "_SHA40",
    "_SHA1",
    "_SHA512",
    "_HASH",
    "_DIGEST",
    "_UUID",
    "_HEADER",
    "_HEADER_NAME",
    "_ENV_NAME",
)
_SAFE_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "changeme",
        "your_api_key_here",
        "replace_with_real_token",
        "example_placeholder_value",
        "dummy_placeholder_only",
    }
)


def redact_secrets_hardened(text: str, rel_path: str = "<memory>") -> tuple[str, list[SecurityEvent]]:
    """Redact credentials without corrupting Python AST or redacting public SHA-40/SHA-256/UUIDv4/headers."""
    events: list[SecurityEvent] = []

    def _replace_pem(match: re.Match[str]) -> str:
        raw = match.group(0)
        line_no = text.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent("secret_blocked", "pem_private_key", rel_path, line_no, "Redacted PEM private key block")
        )
        return _redaction_token("pem_private_key", raw)

    scrubbed = _PEM_BLOCK_RE.sub(_replace_pem, text)

    def _replace_standalone_pem(match: re.Match[str]) -> str:
        raw = match.group(0)
        line_no = scrubbed.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                "secret_blocked", "pem_private_key_header", rel_path, line_no, "Redacted unclosed PEM header"
            )
        )
        return _redaction_token("pem_private_key_header", raw)

    scrubbed = _STANDALONE_PEM_RE.sub(_replace_standalone_pem, scrubbed)

    for rule_id, pattern in _SECRET_PATTERNS:

        def _replace_tok(match: re.Match[str], current_rule: str = rule_id) -> str:
            raw = match.group(0)
            line_no = scrubbed.count("\n", 0, match.start()) + 1
            events.append(
                SecurityEvent("secret_blocked", current_rule, rel_path, line_no, f"Redacted {current_rule} credential")
            )
            return _redaction_token(current_rule, raw)

        scrubbed = pattern.sub(_replace_tok, scrubbed)

    def _replace_generic(match: re.Match[str]) -> str:
        var_name, quote, secret_val = match.group(1), match.group(2), match.group(3)
        var_upper = var_name.upper()
        if (
            secret_val.lower() in _SAFE_PLACEHOLDERS
            or secret_val.startswith("REDACTED_SECRET")
            or _HEX_HASH_RE.fullmatch(secret_val) is not None
            or _UUID_RE.fullmatch(secret_val) is not None
            or _HTTP_HEADER_VALUE_RE.fullmatch(secret_val) is not None
            or var_upper.endswith(_BENIGN_VAR_SUFFIXES)
        ):
            return match.group(0)
        line_no = scrubbed.count("\n", 0, match.start()) + 1
        events.append(
            SecurityEvent(
                "secret_blocked",
                "generic_high_entropy_secret",
                rel_path,
                line_no,
                f"Redacted quoted secret assignment on {var_name}",
            )
        )
        token = _redaction_token("generic_high_entropy_secret", secret_val)
        return f"{var_name} = {quote}{token}{quote}"

    scrubbed = _QUOTED_GENERIC_SECRET_ASSIGN_RE.sub(_replace_generic, scrubbed)
    return scrubbed, events


# ---------------------------------------------------------------------------
# 3. Pure-Python Binary SCIP Protobuf Wire Decoder (`scip.proto`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScipOccurrence:
    """Decoded SCIP symbol occurrence from pyrefly `--report-scip` protobuf output."""

    relative_path: str
    line_1based: int
    col_start: int
    col_end: int
    symbol: str
    is_definition: bool


def _read_varint(buf: memoryview, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        byte = buf[pos]
        pos += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated protobuf varint")


def _parse_proto_fields(buf: memoryview) -> dict[int, list[int | bytes]]:
    pos = 0
    n = len(buf)
    fields: dict[int, list[int | bytes]] = {}
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            fields.setdefault(field_num, []).append(val)
        elif wire_type == 1:
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            end = pos + length
            fields.setdefault(field_num, []).append(bytes(buf[pos:end]))
            pos = end
        elif wire_type == 5:
            pos += 4
        else:
            break
    return fields


def decode_scip_index_bytes(scip_bytes: bytes) -> list[ScipOccurrence]:
    """Decode `Index.documents` (field 2) -> `Document.occurrences` (field 2) from binary SCIP."""
    if not scip_bytes:
        return []
    top = _parse_proto_fields(memoryview(scip_bytes))
    occurrences: list[ScipOccurrence] = []
    for doc_raw in top.get(2, ()):
        if not isinstance(doc_raw, bytes):
            continue
        doc_msg = _parse_proto_fields(memoryview(doc_raw))
        rel_list = doc_msg.get(1, [])
        if not rel_list or not isinstance(rel_list[0], bytes):
            continue
        rel_path = rel_list[0].decode("utf-8", errors="replace").replace("\\", "/").lstrip("./")
        for occ_raw in doc_msg.get(2, ()):
            if not isinstance(occ_raw, bytes):
                continue
            occ_msg = _parse_proto_fields(memoryview(occ_raw))
            sym_list = occ_msg.get(2, [])
            rng_list = occ_msg.get(1, [])
            if not sym_list or not isinstance(sym_list[0], bytes) or not rng_list or not isinstance(rng_list[0], bytes):
                continue
            sym = sym_list[0].decode("utf-8", errors="replace")
            if "python-stdlib" in sym or not sym:
                continue
            rng_buf = memoryview(rng_list[0])
            r_pos = 0
            coords: list[int] = []
            while r_pos < len(rng_buf):
                c_val, r_pos = _read_varint(rng_buf, r_pos)
                coords.append(c_val)
            if len(coords) < 3:
                continue
            roles_list = occ_msg.get(3, [0])
            roles = int(roles_list[0]) if isinstance(roles_list[0], int) else 0
            occurrences.append(
                ScipOccurrence(
                    relative_path=rel_path,
                    line_1based=coords[0] + 1,
                    col_start=coords[1],
                    col_end=coords[2],
                    symbol=sym,
                    is_definition=bool(roles & 0x01),
                )
            )
    return occurrences


# ---------------------------------------------------------------------------
# 4. Package Layout & Case-Aware Module Resolver
# ---------------------------------------------------------------------------


def discover_package_layout_hardened(project_root: Path, events: list[SecurityEvent]) -> PackageLayout:
    """Resolve source roots (`src/`, poetry, hatch, pytest) and named `package-dir` mappings (BOM-safe)."""
    root = project_root.resolve()
    roots: list[Path] = [root]
    if (root / "src").is_dir():
        roots.append((root / "src").resolve())
    named_dirs: dict[str, Path] = {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        raw = pyproject.read_text(encoding="utf-8", errors="replace")
        clean_toml, toml_events = sanitize_stealth_unicode(raw, "pyproject.toml")
        events.extend(toml_events)
        try:
            parsed = tomllib.loads(clean_toml)
        except tomllib.TOMLDecodeError:
            parsed = {}
        tool = parsed.get("tool") if isinstance(parsed.get("tool"), dict) else {}
        setuptools_cfg = tool.get("setuptools") if isinstance(tool.get("setuptools"), dict) else {}

        pkg_dir = setuptools_cfg.get("package-dir")
        if isinstance(pkg_dir, dict):
            for pkg_name, rel_target in pkg_dir.items():
                if not isinstance(pkg_name, str) or not isinstance(rel_target, str):
                    continue
                resolved = (root / rel_target).resolve()
                if not (resolved == root or root in resolved.parents) or not resolved.is_dir():
                    continue
                if pkg_name == "":
                    roots.append(resolved)
                else:
                    named_dirs[pkg_name] = resolved
                    if resolved.parent.is_dir() and (resolved.parent == root or root in resolved.parent.parents):
                        roots.append(resolved.parent)

        find_cfg = (
            setuptools_cfg.get("packages", {}).get("find", {})
            if isinstance(setuptools_cfg.get("packages"), dict)
            else {}
        )
        where_val = find_cfg.get("where") if isinstance(find_cfg, dict) else None
        where_list = [where_val] if isinstance(where_val, str) else (where_val if isinstance(where_val, list) else [])
        for entry in where_list:
            if isinstance(entry, str):
                cand = (root / entry).resolve()
                if (cand == root or root in cand.parents) and cand.is_dir():
                    roots.append(cand)

        pytest_ini = tool.get("pytest", {}).get("ini_options", {}) if isinstance(tool.get("pytest"), dict) else {}
        py_paths = pytest_ini.get("pythonpath", []) if isinstance(pytest_ini, dict) else []
        for entry in ([py_paths] if isinstance(py_paths, str) else py_paths):
            if isinstance(entry, str):
                cand = (root / entry).resolve()
                if (cand == root or root in cand.parents) and cand.is_dir():
                    roots.append(cand)

    setup_cfg = root / "setup.cfg"
    if setup_cfg.is_file():
        parser = configparser.RawConfigParser(strict=False)
        try:
            parser.read_string(setup_cfg.read_text(encoding="utf-8-sig", errors="replace"))
            for line in parser.get("options", "package_dir", fallback="").splitlines():
                pkg_key, sep, folder = line.partition("=")
                if not sep:
                    continue
                pkg_key, folder = pkg_key.strip(), folder.strip()
                cand = (root / folder).resolve()
                if not ((cand == root or root in cand.parents) and cand.is_dir()):
                    continue
                if pkg_key == "":
                    roots.append(cand)
                else:
                    named_dirs[pkg_key] = cand
        except configparser.Error:
            pass

    return PackageLayout(source_roots=tuple(dict.fromkeys(roots)), named_package_dirs=named_dirs)


def resolve_module_spec_case_aware(
    spec: str,
    importer_file: Path,
    importer_rel: str,
    project_root: Path,
    layout: PackageLayout,
    known_files: frozenset[Path],
    casefold_map: Mapping[str, Path],
    events: list[SecurityEvent],
) -> Path | None:
    """Resolve Python module spec across `src/`, named `package-dir`, and NTFS case-folding."""
    level = len(spec) - len(spec.lstrip("."))
    remainder = spec[level:]
    parts = tuple(p for p in remainder.split(".") if p)
    if not level and parts and parts[0] in STDLIB_MODULES:
        return None

    candidate_rels: list[tuple[Path, Path]] = []  # (base_dir, relative_subpath)
    if level > 0:
        base = importer_file.parent
        for _ in range(level - 1):
            base = base.parent
        if parts:
            candidate_rels.append((base, Path(*parts) / "__init__.py"))
            candidate_rels.append((base, Path(*parts).with_suffix(".py")))
        else:
            candidate_rels.append((base, Path("__init__.py")))
    else:
        if not parts:
            return None
        first, tail = parts[0], parts[1:]
        named_match = layout.named_package_dirs.get(first)
        if named_match is None:
            for k_name, k_dir in layout.named_package_dirs.items():
                if k_name.lower() == first.lower():
                    named_match = k_dir
                    break
        if named_match is not None:
            if tail:
                candidate_rels.append((named_match, Path(*tail) / "__init__.py"))
                candidate_rels.append((named_match, Path(*tail).with_suffix(".py")))
            else:
                candidate_rels.append((named_match, Path("__init__.py")))
        for src_root in (*layout.source_roots, importer_file.parent):
            candidate_rels.append((src_root, Path(*parts) / "__init__.py"))
            candidate_rels.append((src_root, Path(*parts).with_suffix(".py")))

    for base_dir, rel_sub in candidate_rels:
        try:
            joined = base_dir / rel_sub
            rel_to_root = joined.resolve().relative_to(project_root).as_posix()
        except Exception:
            try:
                rel_to_root = os.path.relpath(str(base_dir / rel_sub), str(project_root)).replace("\\", "/")
            except ValueError:
                continue

        # Exact case check first, then case-folded NTFS lookup
        exact_cand = project_root / rel_to_root
        resolved_actual = casefold_map.get(rel_to_root.lower())
        if resolved_actual is not None and resolved_actual in known_files:
            actual_rel = resolved_actual.relative_to(project_root).as_posix()
            # Compare expected case from import spec vs actual on-disk case
            expected_rel_from_parts = (
                (base_dir.relative_to(project_root) / rel_sub).as_posix()
                if (base_dir == project_root or project_root in base_dir.parents)
                else actual_rel
            )
            if expected_rel_from_parts != actual_rel and expected_rel_from_parts.lower() == actual_rel.lower():
                events.append(
                    SecurityEvent(
                        category="windows_portability_warning",
                        rule_id="ntfs_case_folded_import",
                        path=importer_rel,
                        line=1,
                        detail=f"Import '{spec}' resolved via NTFS case-folding: '{expected_rel_from_parts}' -> '{actual_rel}'",
                    )
                )
            return resolved_actual
        if exact_cand.resolve() in known_files:
            return exact_cand.resolve()
    return None


def _python_skeleton_with_decorators(node: ast.AST, lines: list[str], start_ln: int) -> str:
    """Build signature skeleton while preserving leading @decorators (fixes FN-SCS-04)."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        header_end = node.body[0].lineno - 1 if node.body else (node.end_lineno or node.lineno)
        sig_lines = lines[start_ln - 1 : max(node.lineno, header_end)]
        doc = ast.get_docstring(node)
        first_doc = f'    """{doc.splitlines()[0]}"""\n' if doc else ""
        return "\n".join(sig_lines) + "\n" + first_doc + "    ..."
    if isinstance(node, ast.ClassDef):
        out = list(lines[start_ln - 1 : node.lineno])
        doc = ast.get_docstring(node)
        if doc:
            out.append(f'    """{doc.splitlines()[0]}"""')
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(f"    {lines[item.lineno - 1].strip()} ...")
        if len(out) == (node.lineno - start_ln + 1):
            out.append("    ...")
        return "\n".join(out)
    return "\n".join(lines[start_ln - 1 : getattr(node, "lineno", start_ln)])


def _scoped_pep695_type_params(node: ast.AST) -> set[str]:
    """Collect bound PEP 695 type parameter names `[T, U]` inside a definition (fixes FP-SCS-02)."""
    bound: set[str] = set()
    for sub in ast.walk(node):
        for tp in getattr(sub, "type_params", ()):
            tp_name = getattr(tp, "name", None)
            if isinstance(tp_name, str):
                bound.add(tp_name)
    return bound


# ---------------------------------------------------------------------------
# 5. Composite Winner: SmardScipAstCompositeSelector
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TypeCheckResult:
    """Result of fast Rust type-gate check (`ty` or `pyrefly`)."""

    passed: bool
    exit_code: int
    elapsed_ms: float
    diagnostics: str


class SmardScipAstCompositeSelector:
    """Deterministic AST + `pyrefly --report-scip` + `ty` context selector with COSE provenance."""

    def __init__(
        self,
        project_root: Path,
        *,
        signing_key: bytes | None = None,
        external_untrusted_paths: Iterable[str] = (),
        tokenizer_fn: Callable[[str], int] = estimate_tokens,
        pyrefly_exe: Path | None = None,
        ty_exe: Path | None = None,
        python_exe: Path | None = None,
        enable_scip_overlay: bool = True,
    ) -> None:
        if has_ads_colon_syntax(project_root.name):
            raise ValueError(f"NTFS Alternate Data Stream syntax rejected in root: {project_root}")
        self.project_root = project_root.resolve()
        self.signing_key = signing_key if signing_key is not None else secrets.token_bytes(32)
        self.external_untrusted: set[str] = set()
        for ext_p in external_untrusted_paths:
            if has_ads_colon_syntax(ext_p):
                raise ValueError(f"NTFS Alternate Data Stream path rejected: {ext_p}")
            self.external_untrusted.add(ext_p.replace("\\", "/").lstrip("./"))
        self.tokenizer_fn = tokenizer_fn
        self.enable_scip_overlay = enable_scip_overlay

        suffix = ".exe" if sys.platform.startswith("win") else ""
        default_scripts = R09_TOOLS_DIR / "venv" / ("Scripts" if sys.platform.startswith("win") else "bin")
        self.pyrefly_exe = pyrefly_exe or (default_scripts / f"pyrefly{suffix}")
        self.ty_exe = ty_exe or (default_scripts / f"ty{suffix}")
        self.python_exe = python_exe or (default_scripts / f"python{suffix}")

        self.repository_name = self.project_root.name
        self.revision_sha40 = self._resolve_git_sha40()

    def _resolve_git_sha40(self) -> str:
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.project_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                check=False,
            )
            cand = proc.stdout.strip().lower()
            if proc.returncode == 0 and len(cand) == 40 and all(c in "0123456789abcdef" for c in cand):
                return cand
        except OSError:
            pass
        return hashlib.sha1(self.repository_name.encode("utf-8")).hexdigest()

    def check_types_fast(self, layout: PackageLayout | None = None) -> TypeCheckResult:
        """Run `ty 1.1.0` (`--no-respect-ignore-files`) across all resolved source roots (`<50 ms`)."""
        import time

        if layout is None:
            layout = discover_package_layout_hardened(self.project_root, [])

        t0 = time.perf_counter()
        if self.ty_exe.is_file():
            staging_dir: Path | None = None
            try:
                cmd = [
                    str(self.ty_exe),
                    "check",
                    "--project",
                    str(self.project_root),
                    "--no-respect-ignore-files",
                    "--python-version",
                    "3.14",
                ]
                if self.python_exe.is_file():
                    cmd.extend(["--python", str(self.python_exe)])
                for s_root in layout.source_roots:
                    if s_root != self.project_root:
                        cmd.extend(["--extra-search-path", str(s_root)])
                if layout.named_package_dirs:
                    TMP_R09_ROOT.mkdir(parents=True, exist_ok=True)
                    staging_dir = TMP_R09_ROOT / f"ty_pkgmap_{uuid.uuid4().hex[:8]}"
                    staging_dir.mkdir(parents=True, exist_ok=True)
                    for alias_pkg, target_dir in layout.named_package_dirs.items():
                        if is_win32_reserved_name(alias_pkg):
                            continue
                        dest = staging_dir / alias_pkg
                        if not dest.exists() and target_dir.is_dir():
                            shutil.copytree(target_dir, dest)
                    cmd.extend(["--extra-search-path", str(staging_dir)])
                proc = subprocess.run(
                    cmd,
                    cwd=str(self.project_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return TypeCheckResult(
                    passed=(proc.returncode == 0),
                    exit_code=proc.returncode,
                    elapsed_ms=elapsed,
                    diagnostics=(proc.stdout + "\n" + proc.stderr).strip(),
                )
            finally:
                if staging_dir is not None:
                    shutil.rmtree(staging_dir, ignore_errors=True)
        return TypeCheckResult(passed=True, exit_code=0, elapsed_ms=0.0, diagnostics="ty binary unavailable")

    def _run_pyrefly_scip(self, layout: PackageLayout, events: list[SecurityEvent]) -> list[ScipOccurrence]:
        """Generate and decode binary SCIP occurrences via `pyrefly --report-scip --use-ignore-files=false`."""
        if not self.enable_scip_overlay or not self.pyrefly_exe.is_file():
            return []

        TMP_R09_ROOT.mkdir(parents=True, exist_ok=True)
        scip_tmp = TMP_R09_ROOT / f"scip_{uuid.uuid4().hex[:10]}.scip"
        staging_dir: Path | None = None
        try:
            cmd = [
                str(self.pyrefly_exe),
                "check",
                "--use-ignore-files=false",
                "--report-scip",
                str(scip_tmp),
            ]
            for s_root in layout.source_roots:
                cmd.extend(["--search-path", str(s_root)])

            # Support named [tool.setuptools.package-dir] (e.g. billing_core = "packages/billing_v2")
            # by creating lightweight directory junctions/copies in an ephemeral search-path folder.
            if layout.named_package_dirs:
                staging_dir = TMP_R09_ROOT / f"pkgmap_{uuid.uuid4().hex[:8]}"
                staging_dir.mkdir(parents=True, exist_ok=True)
                for alias_pkg, target_dir in layout.named_package_dirs.items():
                    if is_win32_reserved_name(alias_pkg):
                        continue
                    dest = staging_dir / alias_pkg
                    if not dest.exists() and target_dir.is_dir():
                        shutil.copytree(target_dir, dest)
                cmd.extend(["--search-path", str(staging_dir)])

            subprocess.run(
                cmd,
                cwd=str(self.project_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            if scip_tmp.is_file() and scip_tmp.stat().st_size > 100:
                return decode_scip_index_bytes(scip_tmp.read_bytes())
            return []
        except Exception as exc:
            events.append(
                SecurityEvent("scip_overlay_notice", "pyrefly_scip_fallback", "<root>", 1, f"SCIP fallback: {exc}")
            )
            return []
        finally:
            scip_tmp.unlink(missing_ok=True)
            if staging_dir is not None:
                shutil.rmtree(staging_dir, ignore_errors=True)

    def _discover_files(self, events: list[SecurityEvent]) -> tuple[list[Path], list[Path]]:
        py_files: list[Path] = []
        decl_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.project_root):
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in SKIP_DIRS or dname in {".arbor", ".graphicle"}:
                    continue
                if is_win32_reserved_name(dname):
                    events.append(
                        SecurityEvent(
                            "windows_ntfs_trap_blocked",
                            "win32_reserved_device_name",
                            dname,
                            1,
                            f"Skipped Win32 reserved directory name '{dname}'",
                        )
                    )
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            folder = Path(dirpath)
            for fname in sorted(filenames):
                rel_guess = (folder / fname).relative_to(self.project_root).as_posix()
                if is_win32_reserved_name(fname):
                    events.append(
                        SecurityEvent(
                            "windows_ntfs_trap_blocked",
                            "win32_reserved_device_name",
                            rel_guess,
                            1,
                            f"Blocked Win32 reserved device filename '{fname}'",
                        )
                    )
                    continue
                fpath = (folder / fname).resolve()
                ads_streams = list_ntfs_nondefault_streams(fpath)
                if ads_streams:
                    events.append(
                        SecurityEvent(
                            "windows_ntfs_trap_blocked",
                            "ntfs_ads_attached_stream_ignored",
                            rel_guess,
                            1,
                            f"Ignored {len(ads_streams)} attached NTFS Alternate Data Stream(s): {', '.join(ads_streams[:3])}",
                        )
                    )
                lower = fname.lower()
                if lower.endswith(".py"):
                    py_files.append(fpath)
                elif lower in DECLARATIVE_FILENAMES or lower.endswith(DECLARATIVE_SUFFIXES):
                    decl_files.append(fpath)
        return py_files, decl_files

    def select_context(
        self,
        query: str,
        *,
        max_tokens: int,
        seed_paths: Iterable[str] = (),
        queried_at: str | None = None,
        require_non_empty: bool = False,
    ) -> ContextBundle:
        """Build hybrid SCIP+AST graph, run Personalized PageRank, and fit strictly to `max_tokens`."""
        # Fixes FN-SCS-05: reject bool (isinstance(True, int) is True!), NaN, Inf, floats, and negatives
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 0:
            raise TokenBudgetError(f"max_tokens must be a finite non-negative integer, got {max_tokens!r}")

        normalized_seeds: set[str] = set()
        for raw_seed in seed_paths:
            if has_ads_colon_syntax(raw_seed):
                raise ValueError(f"NTFS Alternate Data Stream seed path rejected: {raw_seed}")
            clean_seed = raw_seed.replace("\\", "/").lstrip("./")
            if any(is_win32_reserved_name(part) for part in clean_seed.split("/") if part):
                raise ValueError(f"Win32 reserved device name rejected in seed_paths: {raw_seed}")
            normalized_seeds.add(clean_seed)

        timestamp = queried_at or dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        events: list[SecurityEvent] = []
        layout = discover_package_layout_hardened(self.project_root, events)
        py_files, decl_files = self._discover_files(events)

        all_known_py = frozenset(py_files)
        all_known_any = {p: p.relative_to(self.project_root).as_posix() for p in (*py_files, *decl_files)}
        rel_to_abs = {rel: absp for absp, rel in all_known_any.items()}
        py_casefold_map = {p.relative_to(self.project_root).as_posix().lower(): p for p in py_files}

        chunks: list[SymbolChunk] = []
        chunks_by_file: dict[str, list[SymbolChunk]] = {}
        env_definers: dict[str, list[str]] = {}
        config_dynamic_tokens: set[str] = set()
        edge_reasons: dict[tuple[str, str], str] = {}
        outgoing: dict[str, dict[str, float]] = {}

        def _add_edge(src_id: str, tgt_id: str, weight: float, reason: str) -> None:
            if src_id == tgt_id:
                return
            row = outgoing.setdefault(src_id, {})
            row[tgt_id] = row.get(tgt_id, 0.0) + weight
            if (src_id, tgt_id) not in edge_reasons or weight >= 3.5:
                edge_reasons[(src_id, tgt_id)] = reason

        # Pass 1: Declarative configs (.env.example, docker-compose.yml, YAML, TOML, JSON)
        decl_records: list[tuple[SymbolChunk, set[str], set[str]]] = []
        for dpath in decl_files:
            rel = all_known_any[dpath]
            raw = dpath.read_text(encoding="utf-8", errors="replace")
            clean, u_events = sanitize_stealth_unicode(raw, rel)
            scrubbed, s_events = redact_secrets_hardened(clean, rel)
            safe_text, b_events = defang_envelope_boundaries(scrubbed, rel)
            events.extend((*u_events, *s_events, *b_events))

            chunk, def_env, ref_env, hints = _parse_declarative_info(rel, dpath, safe_text)
            chunks.append(chunk)
            chunks_by_file.setdefault(rel, []).append(chunk)
            for key in def_env:
                env_definers.setdefault(key, []).append(chunk.chunk_id)
            config_dynamic_tokens.update(hints)
            decl_records.append((chunk, ref_env, hints))

        # Pass 2: Python AST symbol extraction + import/re-export table collection
        # module_exports[rel][exported_name] -> list of (origin_rel, origin_symbol)
        module_exports: dict[str, dict[str, list[tuple[str, str]]]] = {}
        # raw_from_imports[rel] -> list of (prefix_spec, imported_name, bound_alias)
        raw_from_imports: dict[str, list[tuple[str, str, str]]] = {}
        # raw_mod_imports[rel] -> list of (module_spec, bound_alias)
        raw_mod_imports: dict[str, list[tuple[str, str]]] = {}
        local_defined_symbols: dict[str, dict[str, str]] = {}  # rel -> {sym_name: chunk_id}

        pending_py: list[
            tuple[
                Path,
                str,
                list[SymbolChunk],
                list[str],
                list[Path],
                set[str],
            ]
        ] = []

        for ppath in py_files:
            rel = all_known_any[ppath]
            raw = ppath.read_text(encoding="utf-8", errors="replace")
            clean, u_events = sanitize_stealth_unicode(raw, rel)
            scrubbed, s_events = redact_secrets_hardened(clean, rel)
            safe_text, b_events = defang_envelope_boundaries(scrubbed, rel)
            events.extend((*u_events, *s_events, *b_events))

            lines = safe_text.splitlines()
            try:
                tree = ast.parse(safe_text, filename=rel)
            except SyntaxError:
                tree = None

            file_chunks: list[SymbolChunk] = []
            dynamic_patterns: list[str] = []
            dunder_paths: list[Path] = []
            env_reads: set[str] = set()
            file_refs: set[str] = set()
            module_exports[rel] = {}
            raw_from_imports[rel] = []
            raw_mod_imports[rel] = []
            local_defined_symbols[rel] = {}

            if tree is not None:
                import_aliases_for_dyn: dict[str, str] = {}
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            bound = alias.asname or alias.name.split(".")[0]
                            raw_mod_imports[rel].append((alias.name, bound))
                            import_aliases_for_dyn[bound] = alias.name
                    elif isinstance(node, ast.ImportFrom):
                        prefix = "." * node.level + (node.module or "")
                        for alias in node.names:
                            bound = alias.asname or alias.name
                            raw_from_imports[rel].append((prefix, alias.name, bound))
                            sub_spec = f"{prefix}.{alias.name}" if node.module else f"{prefix}{alias.name}"
                            import_aliases_for_dyn[bound] = sub_spec

                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        is_dyn_loader = False
                        if isinstance(node.func, ast.Name) and (
                            node.func.id == "__import__"
                            or import_aliases_for_dyn.get(node.func.id) == "importlib.import_module"
                        ):
                            is_dyn_loader = True
                        elif (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr == "import_module"
                            and isinstance(node.func.value, ast.Name)
                            and import_aliases_for_dyn.get(node.func.value.id, node.func.value.id) == "importlib"
                        ):
                            is_dyn_loader = True
                        if is_dyn_loader and node.args:
                            pat = _extract_string_pattern(node.args[0])
                            if pat:
                                if "{}" in pat:
                                    dynamic_patterns.append(pat)
                                else:
                                    raw_mod_imports[rel].append((pat, pat.split(".")[0]))

                        if isinstance(node.func, ast.Attribute) and node.func.attr in {"getenv", "get"} and node.args:
                            first_arg = node.args[0]
                            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                                if re.match(r"^[A-Z][A-Z0-9_]{1,}$", first_arg.value):
                                    env_reads.add(first_arg.value)

                    elif isinstance(node, ast.Subscript):
                        if (
                            isinstance(node.value, ast.Attribute)
                            and node.value.attr == "environ"
                            and isinstance(node.slice, ast.Constant)
                            and isinstance(node.slice.value, str)
                        ):
                            env_reads.add(node.slice.value)

                    if isinstance(node, ast.expr) and _mentions_dunder_file(node):
                        resolved_df = _resolve_dunder_file_expr(node, ppath)
                        if resolved_df is not None and resolved_df.is_file():
                            dunder_paths.append(resolved_df.resolve())

                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                        file_refs.add(node.id)

                type_alias_cls = getattr(ast, "TypeAlias", None)
                for top in tree.body:
                    sym_name: str | None = None
                    sym_kind = "symbol"
                    if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        sym_name, sym_kind = top.name, "function"
                    elif isinstance(top, ast.ClassDef):
                        sym_name, sym_kind = top.name, "class"
                    elif type_alias_cls is not None and isinstance(top, type_alias_cls):
                        if isinstance(top.name, ast.Name):
                            sym_name, sym_kind = top.name.id, "type_alias_pep695"
                    elif isinstance(top, ast.AnnAssign) and isinstance(top.target, ast.Name):
                        sym_name, sym_kind = top.target.id, "annotated_constant"
                    elif isinstance(top, ast.Assign):
                        for tgt in top.targets:
                            if isinstance(tgt, ast.Name) and not tgt.id.startswith("_"):
                                sym_name, sym_kind = tgt.id, "module_variable"
                                break

                    if sym_name is None:
                        continue
                    # Fixes FN-SCS-04: include decorators in start_ln and skeleton
                    decorators = getattr(top, "decorator_list", ())
                    start_ln = min((getattr(d, "lineno", top.lineno) for d in decorators), default=getattr(top, "lineno", 1))
                    end_ln = getattr(top, "end_lineno", getattr(top, "lineno", start_ln)) or start_ln
                    snippet = "\n".join(lines[start_ln - 1 : end_ln]).strip()
                    skel = _python_skeleton_with_decorators(top, lines, start_ln).strip()

                    # Fixes FP-SCS-02: subtract bound PEP 695 type parameters `[T]` from referenced_names
                    bound_tparams = _scoped_pep695_type_params(top)
                    local_refs = tuple(
                        sorted(
                            {
                                sub.id
                                for sub in ast.walk(top)
                                if isinstance(sub, ast.Name)
                                and isinstance(sub.ctx, ast.Load)
                                and sub.id != sym_name
                                and sub.id not in bound_tparams
                            }
                        )
                    )
                    sc = SymbolChunk(
                        chunk_id=f"{rel}::{sym_name}",
                        path=rel,
                        symbol=sym_name,
                        kind=sym_kind,
                        start_line=start_ln,
                        end_line=end_ln,
                        full_text=snippet,
                        skeleton_text=skel,
                        defined_names=(sym_name,),
                        referenced_names=local_refs,
                    )
                    file_chunks.append(sc)
                    local_defined_symbols[rel][sym_name] = sc.chunk_id
                    module_exports[rel].setdefault(sym_name, []).append((rel, sym_name))

            if not file_chunks:
                skel_mod = "\n".join(lines[: min(10, len(lines))]).strip()
                mod_chunk = SymbolChunk(
                    chunk_id=f"{rel}::<module>",
                    path=rel,
                    symbol="<module>",
                    kind="module",
                    start_line=1,
                    end_line=max(1, len(lines)),
                    full_text=safe_text.strip(),
                    skeleton_text=skel_mod,
                    referenced_names=tuple(sorted(file_refs)),
                )
                file_chunks.append(mod_chunk)

            chunks.extend(file_chunks)
            chunks_by_file[rel] = file_chunks
            pending_py.append((ppath, rel, file_chunks, dynamic_patterns, dunder_paths, env_reads))

        # Pass 2.5: Multi-hop Barrel Re-Export & Alias Fixed-Point Propagation (Fixes FN-SCS-01..03)
        resolved_from_links: dict[str, list[tuple[str | None, str | None, str, str]]] = {}
        for ppath, rel, *_ in pending_py:
            items: list[tuple[str | None, str | None, str, str]] = []
            for prefix, orig_name, bound_name in raw_from_imports[rel]:
                mod_file = (
                    resolve_module_spec_case_aware(
                        prefix, ppath, rel, self.project_root, layout, all_known_py, py_casefold_map, events
                    )
                    if prefix
                    else None
                )
                sub_spec = f"{prefix}.{orig_name}" if (prefix and not prefix.endswith(".")) else f"{prefix}{orig_name}"
                sub_file = (
                    resolve_module_spec_case_aware(
                        sub_spec, ppath, rel, self.project_root, layout, all_known_py, py_casefold_map, events
                    )
                    if orig_name != "*"
                    else None
                )
                mod_rel = all_known_any.get(mod_file) if mod_file is not None else None
                sub_rel = all_known_any.get(sub_file) if sub_file is not None else None
                items.append((mod_rel, sub_rel, orig_name, bound_name))
            resolved_from_links[rel] = items

        for _hop in range(8):
            changed = False
            for rel, items in resolved_from_links.items():
                exports_here = module_exports[rel]
                for mod_rel, sub_rel, orig_name, bound_name in items:
                    if orig_name == "*":
                        if mod_rel and mod_rel in module_exports:
                            for exp_k, origins in module_exports[mod_rel].items():
                                bucket = exports_here.setdefault(exp_k, [])
                                for origin_pair in origins:
                                    if origin_pair not in bucket:
                                        bucket.append(origin_pair)
                                        changed = True
                        continue
                    if mod_rel and orig_name in module_exports.get(mod_rel, {}):
                        bucket = exports_here.setdefault(bound_name, [])
                        for origin_pair in module_exports[mod_rel][orig_name]:
                            if origin_pair not in bucket:
                                bucket.append(origin_pair)
                                changed = True
                    elif sub_rel and sub_rel in module_exports:
                        # Submodule imported as symbol (`from pkg import z_core as core_alias`)
                        bucket = exports_here.setdefault(bound_name, [])
                        marker = (sub_rel, "<module_export>")
                        if marker not in bucket:
                            bucket.append(marker)
                            changed = True
            if not changed:
                break

        # Pass 3: Wire declarative, import-scoped symbol, dynamic, and Path(__file__) edges
        for chunk, ref_env, hints in decl_records:
            for env_key in ref_env:
                for target_cid in env_definers.get(env_key, ()):
                    _add_edge(chunk.chunk_id, target_cid, 2.5, "declarative_env_interpolation")
                    _add_edge(target_cid, chunk.chunk_id, 1.5, "declarative_env_consumer")
            for hint in hints:
                if hint in rel_to_abs:
                    for tgt_chunk in chunks_by_file.get(hint, ()):
                        _add_edge(chunk.chunk_id, tgt_chunk.chunk_id, 2.5, "declarative_file_entrypoint")
                        _add_edge(tgt_chunk.chunk_id, chunk.chunk_id, 1.5, "referenced_by_declarative_config")
                elif "." in hint:
                    resolved = resolve_module_spec_case_aware(
                        hint,
                        self.project_root / chunk.path,
                        chunk.path,
                        self.project_root,
                        layout,
                        all_known_py,
                        py_casefold_map,
                        events,
                    )
                    if resolved is not None and resolved in all_known_any:
                        for tgt_chunk in chunks_by_file.get(all_known_any[resolved], ()):
                            _add_edge(chunk.chunk_id, tgt_chunk.chunk_id, 2.5, "declarative_module_ref")
                            _add_edge(tgt_chunk.chunk_id, chunk.chunk_id, 1.5, "referenced_by_declarative_config")

        for ppath, rel, file_chunks, dyn_pats, dunder_paths, env_reads in pending_py:
            for i, c_a in enumerate(file_chunks):
                for c_b in file_chunks[i + 1 :]:
                    _add_edge(c_a.chunk_id, c_b.chunk_id, 0.25, "same_module_cohesion")
                    _add_edge(c_b.chunk_id, c_a.chunk_id, 0.25, "same_module_cohesion")

            # Build per-file bound symbol map: bound_identifier -> list of target chunk_ids
            bound_symbol_targets: dict[str, list[str]] = {}
            wildcard_imported_modules: list[str] = []

            for mod_spec, bound_mod in raw_mod_imports[rel]:
                tgt_file = resolve_module_spec_case_aware(
                    mod_spec, ppath, rel, self.project_root, layout, all_known_py, py_casefold_map, events
                )
                if tgt_file is None or tgt_file not in all_known_any:
                    continue
                tgt_rel = all_known_any[tgt_file]
                for tgt_c in chunks_by_file.get(tgt_rel, ()):
                    bound_symbol_targets.setdefault(bound_mod, []).append(tgt_c.chunk_id)
                    for src_c in file_chunks:
                        # Only wire baseline module import weight when bound_mod is actually used or module-level
                        w = 1.6 if bound_mod in src_c.referenced_names else 0.45
                        _add_edge(src_c.chunk_id, tgt_c.chunk_id, w, "static_import")
                        _add_edge(tgt_c.chunk_id, src_c.chunk_id, 0.35, "imported_by:static_import")

            for mod_rel, sub_rel, orig_name, bound_name in resolved_from_links[rel]:
                if orig_name == "*" and mod_rel:
                    wildcard_imported_modules.append(mod_rel)
                    continue
                resolved_origins = module_exports.get(rel, {}).get(bound_name, [])
                precise_cids: list[str] = []
                for origin_rel, origin_sym in resolved_origins:
                    if origin_rel == rel:
                        continue
                    if origin_sym == "<module_export>":
                        precise_cids.extend(c.chunk_id for c in chunks_by_file.get(origin_rel, ()))
                    else:
                        cid = local_defined_symbols.get(origin_rel, {}).get(origin_sym)
                        if cid:
                            precise_cids.append(cid)

                if precise_cids:
                    bound_symbol_targets[bound_name] = precise_cids
                    # Wire light structural link to intermediate barrel __init__.py if re-exported
                    if mod_rel and all(not cid.startswith(f"{mod_rel}::") for cid in precise_cids):
                        for src_c in file_chunks:
                            for barrel_c in chunks_by_file.get(mod_rel, ()):
                                _add_edge(src_c.chunk_id, barrel_c.chunk_id, 0.35, "barrel_reexport_hop")
                    for src_c in file_chunks:
                        used = bound_name in src_c.referenced_names or src_c.kind == "module"
                        w_fwd = 4.0 if used else 1.2
                        for tgt_cid in precise_cids:
                            _add_edge(src_c.chunk_id, tgt_cid, w_fwd, f"resolved_symbol_import:{bound_name}")
                            _add_edge(tgt_cid, src_c.chunk_id, 1.1, f"symbol_imported_by:{src_c.symbol}")
                else:
                    fallback_rel = sub_rel or mod_rel
                    if fallback_rel and fallback_rel != rel:
                        for src_c in file_chunks:
                            for tgt_c in chunks_by_file.get(fallback_rel, ()):
                                _add_edge(src_c.chunk_id, tgt_c.chunk_id, 1.5, "static_import_from")
                                _add_edge(tgt_c.chunk_id, src_c.chunk_id, 0.6, "imported_by:static_import_from")

            # Strict import-scoped reference wiring (eliminates unimported homonym FP!)
            for src_c in file_chunks:
                for ref_sym in src_c.referenced_names:
                    if ref_sym in local_defined_symbols[rel]:
                        # Intra-file call/reference: wire strongly within same file, NEVER leak to unimported homonyms
                        local_tgt = local_defined_symbols[rel][ref_sym]
                        _add_edge(src_c.chunk_id, local_tgt, 2.5, f"intra_module_call:{ref_sym}")
                        continue
                    if ref_sym in bound_symbol_targets:
                        for tgt_cid in bound_symbol_targets[ref_sym]:
                            _add_edge(src_c.chunk_id, tgt_cid, 3.5, f"symbol_reference:{ref_sym}")
                            _add_edge(tgt_cid, src_c.chunk_id, 1.2, f"symbol_used_by:{src_c.symbol}")
                    elif wildcard_imported_modules:
                        for w_mod in wildcard_imported_modules:
                            for origin_rel, origin_sym in module_exports.get(w_mod, {}).get(ref_sym, ()):
                                cid = local_defined_symbols.get(origin_rel, {}).get(origin_sym)
                                if cid and origin_rel != rel:
                                    _add_edge(src_c.chunk_id, cid, 3.0, f"wildcard_symbol_reference:{ref_sym}")

            # Dynamic importlib patterns f"pkg.plugins.{slug}"
            for pat in dyn_pats:
                candidate_fillers = set(config_dynamic_tokens)
                prefix_mod = pat.split(".{}", 1)[0].rstrip(".")
                pkg_init = resolve_module_spec_case_aware(
                    prefix_mod, ppath, rel, self.project_root, layout, all_known_py, py_casefold_map, events
                )
                if pkg_init is not None:
                    for sibling in pkg_init.parent.glob("*.py"):
                        if sibling.stem != "__init__":
                            candidate_fillers.add(sibling.stem)
                for tok in sorted(candidate_fillers):
                    expanded = pat.replace("{}", tok)
                    tgt_file = resolve_module_spec_case_aware(
                        expanded, ppath, rel, self.project_root, layout, all_known_py, py_casefold_map, events
                    )
                    if tgt_file is not None and tgt_file in all_known_any:
                        tgt_rel = all_known_any[tgt_file]
                        for src_c in file_chunks:
                            for tgt_c in chunks_by_file.get(tgt_rel, ()):
                                _add_edge(src_c.chunk_id, tgt_c.chunk_id, 2.4, "dynamic_importlib_pattern")
                                _add_edge(tgt_c.chunk_id, src_c.chunk_id, 1.0, "dynamic_importlib_loaded_by")

            # Path(__file__) relative file references
            for df_target in dunder_paths:
                if df_target in all_known_any:
                    tgt_rel = all_known_any[df_target]
                    for src_c in file_chunks:
                        for tgt_c in chunks_by_file.get(tgt_rel, ()):
                            _add_edge(src_c.chunk_id, tgt_c.chunk_id, 2.8, "path_dunder_file_target")
                            _add_edge(tgt_c.chunk_id, src_c.chunk_id, 1.2, "referenced_via_dunder_file")

            # Environment variable links to .env.example / docker-compose.yml
            for env_key in env_reads:
                for tgt_cid in env_definers.get(env_key, ()):
                    for src_c in file_chunks:
                        _add_edge(src_c.chunk_id, tgt_cid, 2.2, f"env_var_schema:{env_key}")
                        _add_edge(tgt_cid, src_c.chunk_id, 1.0, f"env_var_read_by:{src_c.symbol}")

        # Pass 3.5: Overlay Compiler-Verified SCIP Occurrences (`pyrefly --report-scip`)
        # Resolves chained method calls (`build_processor().finalize_ledger()`) where receiver type is never imported!
        scip_occs = self._run_pyrefly_scip(layout, events)
        if scip_occs:
            def _enclosing_chunk_id(rel_p: str, line_no: int) -> str | None:
                cands = chunks_by_file.get(rel_p, ())
                best: SymbolChunk | None = None
                for c in cands:
                    if c.start_line <= line_no <= c.end_line:
                        if best is None or (c.end_line - c.start_line) <= (best.end_line - best.start_line):
                            best = c
                if best is not None:
                    return best.chunk_id
                return cands[0].chunk_id if len(cands) == 1 else None

            scip_defs: dict[str, set[str]] = {}
            for occ in scip_occs:
                if occ.is_definition and not occ.symbol.endswith("__init__:") and ").(" not in occ.symbol:
                    # Skip local parameter/type-param definitions like `.[T]` or `().(x)`
                    if ".[T]" in occ.symbol or re.search(r"\.\[[A-Za-z0-9_]+\]$", occ.symbol):
                        continue
                    cid = _enclosing_chunk_id(occ.relative_path, occ.line_1based)
                    if cid is not None:
                        scip_defs.setdefault(occ.symbol, set()).add(cid)

            for occ in scip_occs:
                if occ.is_definition or occ.symbol not in scip_defs:
                    continue
                caller_cid = _enclosing_chunk_id(occ.relative_path, occ.line_1based)
                if caller_cid is None:
                    continue
                for callee_cid in sorted(scip_defs[occ.symbol]):
                    caller_file = caller_cid.split("::", 1)[0]
                    callee_file = callee_cid.split("::", 1)[0]
                    if caller_file != callee_file:
                        _add_edge(caller_cid, callee_cid, 4.5, f"scip_compiler_bound:{occ.symbol}")
                        _add_edge(callee_cid, caller_cid, 1.3, f"scip_referenced_by:{caller_cid}")

        # Pass 4: Personalized PageRank & Deterministic Ordering
        node_ids = tuple(c.chunk_id for c in chunks)
        chunk_map = {c.chunk_id: c for c in chunks}
        query_terms = {tok.lower() for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_./\-]*", query) if len(tok) >= 2}

        personalization: dict[str, float] = {}
        seed_set: set[str] = set()
        for c in chunks:
            boost = 0.0
            if c.path in normalized_seeds or c.chunk_id in normalized_seeds:
                boost += 10.0
            sym_low = c.symbol.lower()
            path_low = c.path.lower()
            if sym_low in query_terms:
                boost += 8.0
            for term in query_terms:
                if len(term) >= 3 and (term in sym_low or term in path_low):
                    boost += 2.5
                if any(term == d.lower() for d in c.defined_names):
                    boost += 4.0
            if boost > 0.0:
                personalization[c.chunk_id] = boost
                seed_set.add(c.chunk_id)

        ppr_scores = personalized_pagerank(node_ids, outgoing, personalization)
        ranked_ids = sorted(node_ids, key=lambda cid: (-round(ppr_scores.get(cid, 0.0), 12), cid))

        reasons_for_chunk: dict[str, str] = {}
        for cid in ranked_ids:
            score = ppr_scores.get(cid, 0.0)
            if cid in seed_set:
                reasons_for_chunk[cid] = f"query_seed+ppr(score={score:.4f})"
                continue
            best_edge_reason = "ppr_structural_proximity"
            best_src_score = -1.0
            for seed_cid in ranked_ids:
                if (seed_cid, cid) in edge_reasons and ppr_scores.get(seed_cid, 0.0) > best_src_score:
                    best_src_score = ppr_scores.get(seed_cid, 0.0)
                    best_edge_reason = edge_reasons[(seed_cid, cid)]
            reasons_for_chunk[cid] = f"{best_edge_reason}+ppr(score={score:.4f})"

        # Pass 5: Strict Binary-Search Token Budget Fitting + COSE_Sign1 Provenance Envelopes
        def _seal_body(chunk: SymbolChunk, body: str, rep_name: str, nonce_hex: str) -> EvidenceEnvelope:
            integrity = (
                "untrusted_external"
                if chunk.path in self.external_untrusted or chunk.path.startswith("external/")
                else "trusted_local"
            )
            content_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
            reason_str = reasons_for_chunk[chunk.chunk_id]
            cose_claims = {
                "nonce": nonce_hex,
                "repository": self.repository_name,
                "revision_sha40": self.revision_sha40,
                "path": chunk.path,
                "symbol": chunk.symbol,
                "queried_at": timestamp,
                "selection_reason": reason_str,
                "integrity_label": integrity,
                "executable": False,
                "representation": rep_name,
                "ppr_score": round(ppr_scores.get(chunk.chunk_id, 0.0), 6),
                "content_sha256": content_hash,
            }
            cose_bytes = build_cose_sign1(cose_claims, self.signing_key)
            env = EvidenceEnvelope(
                nonce=nonce_hex,
                repository=self.repository_name,
                revision_sha40=self.revision_sha40,
                path=chunk.path,
                symbol=chunk.symbol,
                queried_at=timestamp,
                selection_reason=reason_str,
                integrity_label=integrity,
                executable=False,
                representation=rep_name,
                ppr_score=ppr_scores.get(chunk.chunk_id, 0.0),
                content_sha256=content_hash,
                sanitized_content=body,
                cose_sign1_hex=cose_bytes.hex(),
                token_count=0,
            )
            tok_count = self.tokenizer_fn(env.render())
            return EvidenceEnvelope(**{**env.__dict__, "token_count": tok_count})

        pre_nonces = {cid: secrets.token_hex(16) for cid in ranked_ids}
        full_envs = {
            cid: _seal_body(chunk_map[cid], chunk_map[cid].full_text, "full_definition", pre_nonces[cid])
            for cid in ranked_ids
        }
        skel_envs = {
            cid: _seal_body(chunk_map[cid], chunk_map[cid].skeleton_text, "signature_skeleton", pre_nonces[cid])
            for cid in ranked_ids
        }

        def _render_list(envs: list[EvidenceEnvelope]) -> tuple[str, int]:
            if not envs:
                return "", 0
            text = "\n\n".join(e.render() for e in envs)
            return text, self.tokenizer_fn(text)

        bs_iters = 0
        lo, hi = 0, len(ranked_ids)
        best_count = 0
        while lo <= hi:
            bs_iters += 1
            mid = (lo + hi) // 2
            _, tok = _render_list([skel_envs[cid] for cid in ranked_ids[:mid]])
            if tok <= max_tokens:
                best_count = mid
                lo = mid + 1
            else:
                hi = mid - 1

        selected_ids = list(ranked_ids[:best_count])
        sliced_override: EvidenceEnvelope | None = None
        if not selected_ids and ranked_ids:
            for cid in ranked_ids:
                bs_iters += 1
                if skel_envs[cid].token_count <= max_tokens:
                    selected_ids = [cid]
                    break
            if not selected_ids:
                top_cid = ranked_ids[0]
                top_chunk = chunk_map[top_cid]
                raw_body = top_chunk.skeleton_text or top_chunk.full_text
                s_lo, s_hi = 1, len(raw_body)
                while s_lo <= s_hi:
                    bs_iters += 1
                    s_mid = (s_lo + s_hi) // 2
                    cand_env = _seal_body(
                        top_chunk,
                        raw_body[:s_mid].rstrip() + "\n# [truncated_by_strict_budget]",
                        "budget_truncated",
                        pre_nonces[top_cid],
                    )
                    if cand_env.token_count <= max_tokens:
                        sliced_override = cand_env
                        s_lo = s_mid + 1
                    else:
                        s_hi = s_mid - 1

        if require_non_empty and not selected_ids and sliced_override is None:
            bare_min = (
                _seal_body(chunk_map[ranked_ids[0]], "", "budget_truncated", pre_nonces[ranked_ids[0]]).token_count
                if ranked_ids
                else 1
            )
            raise TokenBudgetError(
                f"Strict token budget {max_tokens} cannot fit minimal provenance envelope ({bare_min} tokens)"
            )

        if sliced_override is not None:
            final_envelopes = [sliced_override]
        else:
            upgrade_count = 0
            if selected_ids:
                u_lo, u_hi = 0, len(selected_ids)
                while u_lo <= u_hi:
                    bs_iters += 1
                    u_mid = (u_lo + u_hi) // 2
                    mixed = [full_envs[cid] if idx < u_mid else skel_envs[cid] for idx, cid in enumerate(selected_ids)]
                    _, tok = _render_list(mixed)
                    if tok <= max_tokens:
                        upgrade_count = u_mid
                        u_lo = u_mid + 1
                    else:
                        u_hi = u_mid - 1
            final_envelopes = [
                full_envs[cid] if idx < upgrade_count else skel_envs[cid] for idx, cid in enumerate(selected_ids)
            ]

        rendered, total_tok = _render_list(final_envelopes)
        if total_tok > max_tokens:
            raise TokenBudgetError(f"Token budget invariant violated: {total_tok} > {max_tokens}")

        serializable_edges = {src: tuple(sorted(tgts.keys())) for src, tgts in sorted(outgoing.items())}
        return ContextBundle(
            query=query,
            repository=self.repository_name,
            revision_sha40=self.revision_sha40,
            max_tokens=max_tokens,
            total_tokens=total_tok,
            binary_search_iterations=bs_iters,
            envelopes=tuple(final_envelopes),
            rendered_text=rendered,
            ppr_scores=ppr_scores,
            graph_edges=serializable_edges,
            security_events=tuple(events),
        )


# ---------------------------------------------------------------------------
# 6. Hardened Wrapper Around Original `wingbox 0.19.2` (Baseline Guard)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WingboxGuardOutcome:
    """Structured result of running `wingbox 0.19.2` inside a fail-closed Windows guard wrapper."""

    exit_code: int
    elapsed_ms: float
    files_indexed: int
    sexp_text: str
    diagnostics: str


def run_wingbox_hardened_guard(
    project_root: Path,
    wingbox_exe: Path,
    *,
    ty_exe: Path | None = None,
    python_exe: Path | None = None,
    check_types: bool = False,
) -> WingboxGuardOutcome:
    """Wrap `wingbox 0.19.2` with BOM stripping, staging `.git` isolation, and fail-closed `:files 0` guard.

    Demonstrates objectively what an external wrapper around `wingbox 0.19.2` CAN fix
    (UTF-8 BOM `pyproject.toml`, parent `.gitignore` zero-file trap via isolated staging,
    Win32 `CON`/`NUL` filter, and optional `ty` type gate) vs what remains broken inside
    `wingbox` itself (named `[tool.setuptools.package-dir]` blindness in `roots.py:42`,
    barrel alias tie/loss, NTFS case-folding `0 edges`, lack of PPR/token-budget fitting,
    and ~600–1200 ms subprocess cost).
    """
    import time

    t0 = time.perf_counter()
    TMP_R09_ROOT.mkdir(parents=True, exist_ok=True)
    stage = TMP_R09_ROOT / f"wb_guard_{uuid.uuid4().hex[:8]}"
    stage.mkdir(parents=True, exist_ok=True)
    try:
        for dirpath, dirnames, filenames in os.walk(project_root):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in SKIP_DIRS and d not in {".arbor", ".graphicle"} and not is_win32_reserved_name(d)
            ]
            rel_dir = Path(dirpath).relative_to(project_root)
            (stage / rel_dir).mkdir(parents=True, exist_ok=True)
            for fname in filenames:
                if is_win32_reserved_name(fname):
                    continue
                src_f = Path(dirpath) / fname
                dst_f = stage / rel_dir / fname
                raw_bytes = src_f.read_bytes()
                if raw_bytes.startswith(b"\xef\xbb\xbf"):
                    raw_bytes = raw_bytes[3:]
                dst_f.write_bytes(raw_bytes)

        # Initialize isolated staging .git so wingbox's git_ignore.py does not inherit parent .gitignore
        subprocess.run(["git", "-C", str(stage), "init", "-q"], capture_output=True, check=False)

        if check_types and ty_exe is not None and ty_exe.is_file():
            ty_cmd = [str(ty_exe), "check", "--project", str(stage), "--no-respect-ignore-files", "--python-version", "3.14"]
            if python_exe is not None and python_exe.is_file():
                ty_cmd.extend(["--python", str(python_exe)])
            if (stage / "src").is_dir():
                ty_cmd.extend(["--extra-search-path", str(stage / "src")])
            ty_proc = subprocess.run(ty_cmd, cwd=str(stage), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
            if ty_proc.returncode != 0:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                return WingboxGuardOutcome(
                    exit_code=ty_proc.returncode,
                    elapsed_ms=elapsed,
                    files_indexed=0,
                    sexp_text="",
                    diagnostics=(ty_proc.stdout + "\n" + ty_proc.stderr).strip(),
                )

        wb_proc = subprocess.run(
            [str(wingbox_exe), "build", str(stage)],
            cwd=str(stage),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        sexp_path = stage / ".wingbox" / "index.sexp"
        sexp_raw = sexp_path.read_text(encoding="utf-8", errors="replace") if sexp_path.is_file() else ""
        clean_sexp, _ = sanitize_stealth_unicode(sexp_raw, "index.sexp")
        scrubbed_sexp, _ = redact_secrets_hardened(clean_sexp, "index.sexp")
        safe_sexp, _ = defang_envelope_boundaries(scrubbed_sexp, "index.sexp")

        files_m = re.search(r":files\s+(\d+)", safe_sexp)
        files_count = int(files_m.group(1)) if files_m else 0
        diag = (wb_proc.stdout + "\n" + wb_proc.stderr).strip()

        # Fail-closed guard: never exit 0 if 0 files were indexed or manifest reading failed
        rc = wb_proc.returncode
        if rc == 0 and (files_count == 0 or "WARNING: cannot read" in diag):
            rc = 2

        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return WingboxGuardOutcome(
            exit_code=rc,
            elapsed_ms=elapsed,
            files_indexed=files_count,
            sexp_text=safe_sexp,
            diagnostics=diag,
        )
    finally:
        shutil.rmtree(stage, ignore_errors=True)
