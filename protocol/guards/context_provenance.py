"""
Context Provenance Envelope & Fail-Closed SCIP/AST Selector Guard (protocol/guards/context_provenance.py).

Remediated guarantees (C10 + R09 + A8 + Provenance Residuals):
1. Pure-Python Sourcegraph `scip.proto` wire decoder (`decode_scip_documents`) + span-scoped
   SCIP occurrence graph builder (`compute_span_scoped_scip_edges`):
   - Decodes `Index.documents` (`field 2`), `Document.{relative_path=1, occurrences=2, language=4}`,
     and `Occurrence.{range=1, symbol=2, symbol_roles=3}` directly from `.scip` protobuf bytes.
   - Assigns Definition occurrences (`symbol_roles & 0x1`) inside a top-level symbol's 0-based line
     span `[start0, end0]` to that symbol's `chunk_id`, and emits directed edges `caller_cid -> owner_cid`
     ONLY for non-Definition reference occurrences enclosed inside `caller_cid`'s `[start0, end0]`
     span (eliminating the global repo-wide cross-product pollution across unrelated modules).
2. Cross-platform determinism & completeness:
   - Expands `python_platform="all"` across `("darwin", "linux", "win32")` in canonical sorted order.
   - Stages an explicit `pyrefly.toml` (`project-includes = ["**/*.py"]`) in the ephemeral SCIP root
     and fails closed (`ERR_PYREFLY_ZERO_DOCUMENTS_INDEXED`) if Python sources exist but `pyrefly`
     emitted zero indexed SCIP documents.
3. AST-based `@no_type_check` detection (`detect_no_type_check_ast`):
   - Detects `@no_type_check`, `@typing.no_type_check`, `@typing_extensions.no_type_check`, aliased
     imports/assignments (`from typing import no_type_check as skip_tc`, `import typing as t`), and
     decorators on nested class methods/functions, recording a `SecurityEvent` for every occurrence
     and neutralizing exact decorator lines in the ephemeral SCIP staging copy.
4. Atomic `<head_sha>` Git tree verification & explicit `vcs_type` provenance (`discover_and_resolve_atomic_context`):
   - Rejects symlinks and NTFS junctions on `project_root` and all descendants BEFORE reading bytes.
   - Captures `<head_sha>` ONCE via `git rev-parse --verify HEAD^{commit}`, inspects `git ls-tree -r -z <head_sha>`
     BEFORE disk reads, and rejects any non-regular Git object mode (`120000` symlink, `160000` gitlink)
     even on Windows `core.symlinks=false`.
   - Reads immutable committed Git blobs directly from `<oid>` when clean (`vcs_type="git"`), marks
     authorized dirty snapshots `vcs_type="git_dirty_snapshot"`, distinguishes genuine non-Git directories
     (`vcs_type="nongit_snapshot"`) from corrupt Git repositories (`ERR_GIT_REPOSITORY_INVALID`), and
     detects `.gitignore`-masked `.py` files on disk.
"""
from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass, field
import hashlib
import hmac
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

ALLOWED_PYTHON_PLATFORMS: frozenset[str] = frozenset({"all", "win32", "linux", "darwin"})
ALLOWED_VCS_TYPES: frozenset[str] = frozenset({"git", "git_dirty_snapshot", "nongit_snapshot"})
SCIP_ROLE_DEFINITION = 0x1

_GK_OPEN_LINE_RE = re.compile(
    r'^\[EVIDENCE nonce="(?P<nonce>[0-9a-f]{32,64})" '
    r'integrity="untrusted_external" executable="false" '
    r'repo="(?P<repo>(?:\\.|[^"\\])*)" '
    r'sha="(?P<sha>[0-9a-f]{40})" '
    r'path="(?P<path>(?:\\.|[^"\\])*)" '
    r'symbol="(?P<symbol>(?:\\.|[^"\\])*)" '
    r'queried_at="(?P<queried_at>(?:\\.|[^"\\])*)" '
    r'reason="(?P<reason>(?:\\.|[^"\\])*)"\]$'
)
_GK_CLOSE_LINE_RE = re.compile(r'^\[/EVIDENCE nonce="(?P<nonce>[0-9a-f]{32,64})"\]$')


@dataclass(frozen=True)
class SecurityEvent:
    category: str
    code: str
    path: str
    line: int
    detail: str


@dataclass(frozen=True)
class ProvenanceEnvelope:
    nonce: str
    repository: str
    commit_sha: str
    path: str
    symbol: str
    queried_at: str
    selection_reason: str
    sanitized_content: str
    rendered_block: str
    envelope_mac: str
    gatekeeper_envelope: dict[str, Any]


@dataclass(frozen=True)
class TypeCheckResult:
    passed: bool
    exit_code: int
    diagnostics: str


@dataclass
class ContextSelectionBundle:
    repository: str
    commit_sha: str
    worktree_dirty: bool
    envelopes: list[ProvenanceEnvelope]
    rendered_text: str
    graph_edges: dict[str, list[str]]
    security_events: list[SecurityEvent] = field(default_factory=list)
    vcs_type: str = "git"


@dataclass(frozen=True)
class ScipOccurrence:
    start_line: int  # 0-based inclusive
    start_col: int
    end_line: int    # 0-based inclusive
    end_col: int
    symbol: str
    symbol_roles: int


@dataclass(frozen=True)
class ScipDocument:
    relative_path: str
    language: str
    occurrences: tuple[ScipOccurrence, ...]


def _strip_win32_verbatim(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def _pb_decode_varint(buf: bytes, pos: int, limit: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= limit:
            raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift >= 64:
            raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: varint overflow")


def _pb_iter_fields(buf: bytes, start: int = 0, end: int | None = None):
    pos = start
    limit = len(buf) if end is None else end
    while pos < limit:
        tag, pos = _pb_decode_varint(buf, pos, limit)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: invalid field_num=0")
        if wire_type == 0:
            val, pos = _pb_decode_varint(buf, pos, limit)
            yield field_num, wire_type, val
        elif wire_type == 1:
            if pos + 8 > limit:
                raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: truncated fixed64")
            yield field_num, wire_type, buf[pos : pos + 8]
            pos += 8
        elif wire_type == 2:
            length, pos = _pb_decode_varint(buf, pos, limit)
            if pos + length > limit:
                raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: truncated bytes/submessage")
            yield field_num, wire_type, buf[pos : pos + length]
            pos += length
        elif wire_type == 5:
            if pos + 4 > limit:
                raise ValueError("ERR_MALFORMED_SCIP_PROTOBUF: truncated fixed32")
            yield field_num, wire_type, buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"ERR_MALFORMED_SCIP_PROTOBUF: unsupported wire_type={wire_type}")


def decode_scip_documents(raw_scip: bytes) -> list[ScipDocument]:
    """
    Pure-Python Sourcegraph `scip.proto` decoder verified against `pyrefly`:
      - `Index.documents` = field 2 (repeated `Document`)
      - `Document.relative_path` = field 1, `occurrences` = field 2, `language` = field 4
      - `Occurrence.range` = field 1, `symbol` = field 2, `symbol_roles` = field 3 (`Definition = 0x1`)
    """
    docs: list[ScipDocument] = []
    for fnum, wtype, val in _pb_iter_fields(raw_scip):
        if fnum != 2 or wtype != 2:
            continue
        rel_path = ""
        lang = ""
        occs: list[ScipOccurrence] = []
        for df, dw, dv in _pb_iter_fields(val):
            if df == 1 and dw == 2:
                rel_path = dv.decode("utf-8").replace("\\", "/")
                if rel_path.startswith("./"):
                    rel_path = rel_path[2:]
            elif df == 4 and dw == 2:
                lang = dv.decode("utf-8", errors="replace")
            elif df == 2 and dw == 2:
                rng: list[int] = []
                sym = ""
                roles = 0
                for of, ow, ov in _pb_iter_fields(dv):
                    if of == 1:
                        if ow == 2:
                            p = 0
                            lim = len(ov)
                            while p < lim:
                                rv, p = _pb_decode_varint(ov, p, lim)
                                rng.append(rv)
                        elif ow == 0:
                            rng.append(int(ov))
                    elif of == 2 and ow == 2:
                        sym = ov.decode("utf-8", errors="replace")
                    elif of == 3 and ow == 0:
                        roles = int(ov)
                if sym and len(rng) in (3, 4):
                    s_ln, s_col = rng[0], rng[1]
                    e_ln = rng[0] if len(rng) == 3 else rng[2]
                    e_col = rng[2] if len(rng) == 3 else rng[3]
                    occs.append(ScipOccurrence(s_ln, s_col, e_ln, e_col, sym, roles))
        if rel_path:
            docs.append(ScipDocument(relative_path=rel_path, language=lang, occurrences=tuple(occs)))
    return docs


def compute_span_scoped_scip_edges(
    scip_docs_all_platforms: Sequence[ScipDocument],
    symbol_spans: list[tuple[str, str, int, int]],  # (cid, rel_posix, start_ln_1based, end_ln_1based)
) -> dict[str, set[str]]:
    """
    Map SCIP occurrences strictly within `[start_ln, end_ln]` of each `Document(rel_posix)`:
    - Pass A: Definition occurrences (`symbol_roles & 1 != 0`) inside a chunk's 0-based `[start0, end0]`
      register `scip_symbol -> owner_cid` (including class methods `Sensor#calibrate().` -> `models.py::Sensor`).
    - Pass B: Non-Definition occurrences (`symbol_roles & 1 == 0`) inside `caller_cid`'s `[start0, end0]`
      add a directed edge `caller_cid -> owner_cid` iff `owner_cid != caller_cid`.
    """
    spans_by_doc: dict[str, list[tuple[str, int, int]]] = {}
    edges: dict[str, set[str]] = {}
    for cid, rel_posix, start_1b, end_1b in symbol_spans:
        spans_by_doc.setdefault(rel_posix, []).append((cid, start_1b - 1, end_1b - 1))
        edges.setdefault(cid, set())

    scip_sym_to_cid: dict[str, str] = {}
    for doc in scip_docs_all_platforms:
        doc_spans = spans_by_doc.get(doc.relative_path, ())
        if not doc_spans:
            continue
        for occ in doc.occurrences:
            if not (occ.symbol_roles & SCIP_ROLE_DEFINITION):
                continue
            if occ.symbol.startswith("local ") or occ.symbol.endswith("/__init__:"):
                continue
            for cid, s0, e0 in doc_spans:
                if s0 <= occ.start_line <= e0 and occ.end_line <= e0:
                    scip_sym_to_cid[occ.symbol] = cid
                    break

    for doc in scip_docs_all_platforms:
        doc_spans = spans_by_doc.get(doc.relative_path, ())
        if not doc_spans:
            continue
        for occ in doc.occurrences:
            if occ.symbol_roles & SCIP_ROLE_DEFINITION:
                continue
            target_cid = scip_sym_to_cid.get(occ.symbol)
            if target_cid is None:
                continue
            for caller_cid, s0, e0 in doc_spans:
                if s0 <= occ.start_line and occ.end_line <= e0:
                    if target_cid != caller_cid:
                        edges[caller_cid].add(target_cid)
                    break

    return edges


def detect_no_type_check_ast(tree: ast.Module) -> tuple[list[tuple[int, str]], set[int]]:
    """
    Detect `@no_type_check`, `@typing.no_type_check`, `@typing_extensions.no_type_check`,
    aliased imports/assignments, and decorators on nested class methods / functions.
    Returns `(events_list_of_(lineno, qualname), decorator_1based_lines_to_neutralize)`.
    """
    typing_mod_aliases: set[str] = set()
    ntc_func_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("typing", "typing_extensions"):
                    typing_mod_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in ("typing", "typing_extensions"):
            for alias in node.names:
                if alias.name == "no_type_check":
                    ntc_func_aliases.add(alias.asname or alias.name)

    # Also support bare `@no_type_check` / `@typing.no_type_check` even if imported via wildcard
    ntc_func_aliases.add("no_type_check")
    typing_mod_aliases.update({"typing", "typing_extensions"})

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, (ast.Name, ast.Attribute)):
            is_ntc_rhs = (
                (isinstance(stmt.value, ast.Name) and stmt.value.id in ntc_func_aliases)
                or (
                    isinstance(stmt.value, ast.Attribute)
                    and stmt.value.attr == "no_type_check"
                    and isinstance(stmt.value.value, ast.Name)
                    and stmt.value.value.id in typing_mod_aliases
                )
            )
            if is_ntc_rhs:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        ntc_func_aliases.add(tgt.id)

    hits: list[tuple[int, str]] = []
    lines_to_neutralize: set[int] = set()

    def _visit_scope(stmts: list[ast.stmt], prefix: str) -> None:
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                qname = f"{prefix}.{s.name}" if prefix else s.name
                for dec in s.decorator_list:
                    target = dec.func if isinstance(dec, ast.Call) else dec
                    matched = (
                        (isinstance(target, ast.Name) and target.id in ntc_func_aliases)
                        or (
                            isinstance(target, ast.Attribute)
                            and target.attr == "no_type_check"
                            and isinstance(target.value, ast.Name)
                            and target.value.id in typing_mod_aliases
                        )
                    )
                    if matched:
                        hits.append((dec.lineno, qname))
                        end_d = getattr(dec, "end_lineno", dec.lineno) or dec.lineno
                        for ln_no in range(dec.lineno, end_d + 1):
                            lines_to_neutralize.add(ln_no)
                _visit_scope(s.body, qname)

    _visit_scope(tree.body, "")
    return sorted(hits), lines_to_neutralize


def _compute_content_manifest_digest(files: list[tuple[str, bytes]], prefix_tag: str) -> str:
    h = hashlib.sha256(prefix_tag.encode("utf-8") + b"\x00")
    for rel_posix, raw in sorted(files, key=lambda x: x[0]):
        h.update(rel_posix.encode("utf-8") + b"\x00")
        h.update(hashlib.sha256(raw).digest() + b"\x00")
    return h.hexdigest()[:40]


def discover_and_resolve_atomic_context(
    project_root: pathlib.Path,
    *,
    allow_dirty_worktree: bool = False,
) -> tuple[str, bool, str, list[tuple[str, bytes]]]:
    """
    Atomic fail-closed revision & Python source discovery:
    1. Rejects symlinks and NTFS junctions on `project_root` and all descendants BEFORE reading bytes.
    2. Distinguishes genuine non-Git directories (`vcs_type="nongit_snapshot"`) from corrupt Git repos.
    3. Pins `<head_sha>` ONCE via `git rev-parse --verify HEAD^{commit}`, enumerates `<head_sha>`
       via `git ls-tree -r -z <head_sha>`, and rejects non-regular Git object modes (`120000`, `160000`)
       BEFORE reading disk bytes.
    4. When clean, verifies on-disk `.py` set (catching `.gitignore`-masked `.py` files) and returns
       immutable committed Git blob bytes directly from `<oid>` with `vcs_type="git"`.
    """
    if not project_root.exists() or not project_root.is_dir():
        raise ValueError(f"ERR_INVALID_PROJECT_ROOT: {project_root}")
    if project_root.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(project_root)):
        raise ValueError(f"ERR_SYMLINK_OR_JUNCTION_IN_CONTEXT: {project_root}")

    proj_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(project_root)))

    disk_py_paths: dict[str, pathlib.Path] = {}
    for cur_root, dirs, files in os.walk(proj_real, topdown=True, followlinks=False):
        cur_p = pathlib.Path(cur_root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = cur_p / d
            if dp.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(dp)):
                if d.startswith(".") or d == "__pycache__":
                    continue
                raise ValueError(
                    f"ERR_SYMLINK_OR_JUNCTION_IN_CONTEXT: directory '{dp.relative_to(proj_real).as_posix()}'"
                )
            if d == "__pycache__" or d.startswith("."):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for f in sorted(files):
            if f.startswith("."):
                continue
            fp = cur_p / f
            rel_posix = fp.relative_to(proj_real).as_posix()
            if fp.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(fp)):
                raise ValueError(f"ERR_SYMLINK_OR_JUNCTION_IN_CONTEXT: file '{rel_posix}'")
            if not f.endswith(".py"):
                continue
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"ERR_NON_REGULAR_FILE_IN_CONTEXT: '{rel_posix}'")
            disk_py_paths[rel_posix] = fp

    try:
        p_top = subprocess.run(
            ["git", "-C", str(proj_real), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
    except OSError as exc:
        raise ValueError(f"ERR_GIT_EXEC_FAILED: {exc}") from exc

    if p_top.returncode != 0:
        combined = ((p_top.stderr or "") + "\n" + (p_top.stdout or "")).lower()
        has_dot_git = any((anc / ".git").exists() for anc in (proj_real, *proj_real.parents))
        if "not a git repository" in combined and not has_dot_git:
            discovered = [(rel, p.read_bytes()) for rel, p in sorted(disk_py_paths.items())]
            digest = _compute_content_manifest_digest(discovered, "smard-nongit-snapshot-v1")
            return digest, False, "nongit_snapshot", discovered
        raise ValueError(f"ERR_GIT_REPOSITORY_INVALID: {(p_top.stderr or p_top.stdout).strip()}")

    top_real = pathlib.Path(_strip_win32_verbatim(os.path.realpath(p_top.stdout.strip())))
    sub_prefix = proj_real.relative_to(top_real).as_posix()

    p_head = subprocess.run(
        ["git", "-C", str(top_real), "rev-parse", "--verify", "HEAD^{commit}"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if p_head.returncode != 0:
        raise ValueError("ERR_UNBORN_GIT_HEAD: Git repository has no committed HEAD")
    head_sha = p_head.stdout.strip().lower()

    p_tree = subprocess.run(
        ["git", "-C", str(top_real), "-c", "core.quotePath=false", "ls-tree", "-r", "-z", head_sha],
        capture_output=True, check=False,
    )
    if p_tree.returncode != 0:
        raise ValueError(f"ERR_GIT_LS_TREE_FAILED: Unable to read tree for {head_sha}")

    tree_py_oids: dict[str, str] = {}
    prefix_with_slash = "" if sub_prefix == "." else f"{sub_prefix}/"
    for rec in p_tree.stdout.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        git_rel = path_b.decode("utf-8")
        if prefix_with_slash:
            if not git_rel.startswith(prefix_with_slash):
                continue
            rel_local = git_rel[len(prefix_with_slash) :]
        else:
            rel_local = git_rel

        parts = rel_local.split("/")
        if "__pycache__" in parts or any(pt.startswith(".") for pt in parts):
            continue
        mode, obj_type, oid = meta_b.decode("ascii").split()
        if mode not in ("100644", "100755") or obj_type != "blob":
            raise ValueError(
                f"ERR_FORBIDDEN_GIT_OBJECT_MODE: '{rel_local}' has forbidden Git mode {mode} ({obj_type}) in {head_sha}"
            )
        if rel_local.endswith(".py"):
            tree_py_oids[rel_local] = oid

    p_status = subprocess.run(
        ["git", "-C", str(top_real), "-c", "core.quotePath=false", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        capture_output=True, check=False,
    )
    if p_status.returncode != 0:
        raise ValueError("ERR_GIT_STATUS_FAILED: Unable to verify worktree cleanliness")

    is_dirty = len(p_status.stdout.strip(b"\x00")) > 0 or (set(disk_py_paths.keys()) != set(tree_py_oids.keys()))

    committed_blobs: dict[str, bytes] = {}
    if not is_dirty:
        for rel_local, oid in sorted(tree_py_oids.items()):
            p_blob = subprocess.run(
                ["git", "-C", str(top_real), "cat-file", "blob", oid],
                capture_output=True, check=False,
            )
            if p_blob.returncode != 0:
                raise ValueError(f"ERR_GIT_BLOB_UNREADABLE: '{rel_local}' ({oid})")
            blob_bytes = p_blob.stdout
            disk_bytes = disk_py_paths[rel_local].read_bytes()
            if disk_bytes != blob_bytes and disk_bytes.replace(b"\r\n", b"\n") != blob_bytes.replace(b"\r\n", b"\n"):
                is_dirty = True
                break
            committed_blobs[rel_local] = blob_bytes

    if is_dirty:
        if not allow_dirty_worktree:
            raise ValueError(
                "ERR_DIRTY_WORKTREE_PROVENANCE: Working tree or ignored Python files diverge from clean HEAD tree."
            )
        discovered_dirty = [(rel, p.read_bytes()) for rel, p in sorted(disk_py_paths.items())]
        dirty_digest = _compute_content_manifest_digest(discovered_dirty, f"smard-dirty-worktree-v1::{head_sha}")
        if dirty_digest == head_sha:
            dirty_digest = hashlib.sha256(head_sha.encode("ascii")).hexdigest()[:40]
        return dirty_digest, True, "git_dirty_snapshot", discovered_dirty

    return head_sha, False, "git", sorted(committed_blobs.items())


def resolve_verified_worktree_revision(
    project_root: pathlib.Path,
    discovered_files: list[tuple[str, bytes]] | None = None,
    *,
    allow_dirty_worktree: bool = False,
) -> tuple[str, bool]:
    """Backwards-compatible `(revision_sha40, is_dirty)` wrapper around `discover_and_resolve_atomic_context`."""
    rev, is_dirty, _vcs_type, _files = discover_and_resolve_atomic_context(
        project_root, allow_dirty_worktree=allow_dirty_worktree
    )
    if discovered_files is not None and not is_dirty:
        if {r for r, _ in discovered_files} != {r for r, _ in _files}:
            if not allow_dirty_worktree:
                raise ValueError("ERR_DIRTY_WORKTREE_PROVENANCE: Supplied file set diverges from atomic context")
            dirty_digest = _compute_content_manifest_digest(discovered_files, f"smard-dirty-worktree-v1::{rev}")
            return dirty_digest, True
    return rev, is_dirty


def verify_provenance_bundle(
    rendered_text: str,
    envelopes: list[ProvenanceEnvelope] | None,
) -> list[dict[str, str]]:
    """
    Cryptographically verify rendered `[EVIDENCE ...]` blocks end-to-end against `envelopes`:
    - Rejects `envelopes=None`.
    - Parses all 7 header attributes from `rendered_text` without unescaping wire strings.
    - Verifies `vcs_context["type"] in ALLOWED_VCS_TYPES`, exact `raw_block == env_obj.rendered_block`,
      and recomputes HMAC-SHA256 directly from the parsed `rendered_text` payload.
    """
    if envelopes is None:
        raise ValueError("ERR_MISSING_ENVELOPE_SEALS: envelopes list is mandatory for HMAC verification")

    lines = rendered_text.splitlines()
    idx = 0
    parsed_blocks: list[dict[str, str]] = []
    while idx < len(lines):
        if not lines[idx].strip():
            idx += 1
            continue
        open_line = lines[idx]
        m_open = _GK_OPEN_LINE_RE.match(open_line)
        if not m_open:
            raise ValueError(f"ERR_MALFORMED_EVIDENCE_HEADER at line {idx + 1}: {open_line[:80]!r}")
        idx += 1
        body_lines: list[str] = []
        closed = False
        while idx < len(lines):
            m_close = _GK_CLOSE_LINE_RE.match(lines[idx])
            if m_close:
                if m_close.group("nonce") != m_open.group("nonce"):
                    raise ValueError("ERR_NONCE_MISMATCH_ON_CLOSE_TAG")
                close_line = lines[idx]
                body_str = "\n".join(body_lines)
                raw_block = f"{open_line}\n{body_str}\n{close_line}"
                parsed_blocks.append({
                    "nonce": m_open.group("nonce"),
                    "repo": m_open.group("repo"),
                    "sha40": m_open.group("sha"),
                    "path": m_open.group("path"),
                    "symbol": m_open.group("symbol"),
                    "queried_at": m_open.group("queried_at"),
                    "reason": m_open.group("reason"),
                    "body": body_str,
                    "raw_block": raw_block,
                })
                closed = True
                idx += 1
                break
            body_lines.append(lines[idx])
            idx += 1
        if not closed:
            raise ValueError("ERR_UNCLOSED_EVIDENCE_BLOCK")

    if len(parsed_blocks) != len(envelopes):
        raise ValueError(f"ERR_ENVELOPE_COUNT_MISMATCH: text has {len(parsed_blocks)}, envelopes has {len(envelopes)}")

    for blk, env_obj in zip(parsed_blocks, envelopes, strict=True):
        gk_env = env_obj.gatekeeper_envelope
        vcs_type = str(gk_env.get("vcs_context", {}).get("type", ""))
        if vcs_type not in ALLOWED_VCS_TYPES:
            raise ValueError(f"ERR_INVALID_VCS_CONTEXT_TYPE: {vcs_type!r}")

        if (
            blk["raw_block"] != env_obj.rendered_block
            or blk["raw_block"] != gk_env.get("rendered_block")
            or blk["nonce"] != env_obj.nonce
            or blk["sha40"] != env_obj.commit_sha
            or blk["sha40"] != gk_env.get("vcs_context", {}).get("revision_sha40")
            or blk["repo"] != gk_env.get("vcs_context", {}).get("repository")
            or blk["path"] != gk_env.get("file_attribution", {}).get("path")
            or blk["symbol"] != gk_env.get("file_attribution", {}).get("symbol")
            or blk["queried_at"] != gk_env.get("queried_at")
            or blk["reason"] != gk_env.get("selection_reason")
            or blk["body"] != env_obj.sanitized_content
        ):
            raise ValueError("ERR_RENDERED_HEADER_OR_BODY_DIVERGENCE: Rendered block does not match sealed metadata")

        reconstructed_payload = {
            "envelope_nonce": blk["nonce"],
            "integrity_label": "untrusted_external",
            "executable": False,
            "vcs_context": {
                "type": vcs_type,
                "repository": blk["repo"],
                "revision_sha40": blk["sha40"],
            },
            "file_attribution": {
                "path": blk["path"],
                "symbol": blk["symbol"],
            },
            "queried_at": blk["queried_at"],
            "selection_reason": blk["reason"],
            "rendered_block": blk["raw_block"],
        }
        expected_mac = gk._compute_envelope_mac(reconstructed_payload)
        if not hmac.compare_digest(env_obj.envelope_mac, expected_mac):
            raise ValueError("ERR_ENVELOPE_HMAC_MISMATCH: Tampered rendered_text rejected")

    return parsed_blocks


class DeterministicScipContextSelector:
    """
    Fail-closed Python AST + `pyrefly` SCIP protobuf decoder + `ty` static type selector with
    deterministic cross-OS `--python-platform` (`darwin`, `linux`, `win32`) pinning and
    AST-verified `@no_type_check` handling.
    """

    def __init__(
        self,
        project_root: pathlib.Path,
        *,
        repository_name: str = "local/repo",
        queried_at: str = "2026-12-03T00:00:00Z",
        allow_dirty_worktree: bool = False,
        enable_scip_overlay: bool = True,
        strict_scip: bool = True,
        python_platform: str = "all",
        python_version: str = "3.14",
        ty_exe: pathlib.Path | None = None,
        pyrefly_exe: pathlib.Path | None = None,
    ) -> None:
        if python_platform not in ALLOWED_PYTHON_PLATFORMS:
            raise ValueError(f"Unsupported python_platform: {python_platform!r}")
        if not re.fullmatch(r"\d+\.\d+", python_version):
            raise ValueError(f"Invalid python_version: {python_version!r}")

        self.project_root = project_root
        self.repository_name = repository_name
        self.queried_at = queried_at
        self.allow_dirty_worktree = allow_dirty_worktree
        self.enable_scip_overlay = enable_scip_overlay
        self.strict_scip = strict_scip
        self.python_platform = python_platform
        self.python_version = python_version

        venv_bin = pathlib.Path(sys.executable).resolve().parent
        exe_suf = ".exe" if sys.platform == "win32" else ""
        self._explicit_ty_exe = ty_exe is not None
        self._explicit_pyrefly_exe = pyrefly_exe is not None
        self.ty_exe = ty_exe if ty_exe is not None else (venv_bin / f"ty{exe_suf}")
        self.pyrefly_exe = pyrefly_exe if pyrefly_exe is not None else (venv_bin / f"pyrefly{exe_suf}")

    def check_types_fast(self) -> TypeCheckResult:
        """Execute `ty check` fail-closed (`passed=False, exit_code=2` if `ty` binary is unavailable)."""
        if not self.ty_exe.is_file():
            if self._explicit_ty_exe:
                return TypeCheckResult(
                    passed=False,
                    exit_code=2,
                    diagnostics=f"ERR_TY_BINARY_UNAVAILABLE: {self.ty_exe}",
                )
            w = shutil.which("ty") or shutil.which("ty.exe")
            if w:
                self.ty_exe = pathlib.Path(w)
            else:
                return TypeCheckResult(
                    passed=False,
                    exit_code=2,
                    diagnostics=f"ERR_TY_BINARY_UNAVAILABLE: {self.ty_exe}",
                )

        cmd = [
            str(self.ty_exe),
            "check",
            "--project",
            str(self.project_root),
            "--no-respect-ignore-files",
            "--python-version",
            self.python_version,
            "--python-platform",
            self.python_platform,
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.project_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except OSError as exc:
            return TypeCheckResult(passed=False, exit_code=2, diagnostics=f"ERR_TY_EXEC_FAILED: {exc}")

        diag = (proc.stdout + "\n" + proc.stderr).strip()
        return TypeCheckResult(passed=(proc.returncode == 0), exit_code=proc.returncode, diagnostics=diag)

    def _run_pyrefly_scip(
        self,
        py_files: list[tuple[str, bytes]],
        neutralize_lines_by_file: dict[str, set[int]],
        events: list[SecurityEvent],
    ) -> list[ScipDocument]:
        if not self.enable_scip_overlay or not py_files:
            return []
        if not self.pyrefly_exe.is_file():
            w = None if self._explicit_pyrefly_exe else (shutil.which("pyrefly") or shutil.which("pyrefly.exe"))
            if w:
                self.pyrefly_exe = pathlib.Path(w)
            else:
                events.append(
                    SecurityEvent("scip_overlay_degraded", "pyrefly_binary_unavailable", "<root>", 1, f"Missing {self.pyrefly_exe}")
                )
                if self.strict_scip:
                    raise RuntimeError(f"ERR_PYREFLY_BINARY_UNAVAILABLE: {self.pyrefly_exe}")
                return []

        platforms = ("darwin", "linux", "win32") if self.python_platform == "all" else (self.python_platform,)
        all_docs: list[ScipDocument] = []

        with tempfile.TemporaryDirectory(prefix="smard_scip_stage_") as td:
            stage_root = pathlib.Path(td) / "proj"
            stage_root.mkdir(parents=True, exist_ok=True)
            (stage_root / "pyrefly.toml").write_text('project-includes = ["**/*.py"]\n', encoding="utf-8")

            for rel_posix, raw_b in py_files:
                src_txt = raw_b.decode("utf-8-sig")
                lines_to_mask = neutralize_lines_by_file.get(rel_posix)
                if lines_to_mask:
                    out_lines = [
                        "# [no_type_check_neutralized_for_scip]" if idx_1b in lines_to_mask else ln
                        for idx_1b, ln in enumerate(src_txt.splitlines(), start=1)
                    ]
                    src_txt = "\n".join(out_lines) + ("\n" if src_txt.endswith("\n") else "")
                dest = stage_root / rel_posix
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(src_txt, encoding="utf-8")

            for plat in platforms:
                scip_out = pathlib.Path(td) / f"index_{plat}.scip"
                cmd = [
                    str(self.pyrefly_exe),
                    "check",
                    "--preset",
                    "strict",
                    "--use-ignore-files=false",
                    "--python-version",
                    self.python_version,
                    "--python-platform",
                    plat,
                    "--report-scip",
                    str(scip_out),
                    str(stage_root),
                ]
                proc = subprocess.run(
                    cmd,
                    cwd=str(stage_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                )
                if proc.returncode != 0:
                    summary = " | ".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[:2])
                    events.append(
                        SecurityEvent(
                            "scip_overlay_degraded",
                            "pyrefly_nonzero_exit_partial_scip_discarded",
                            "<root>",
                            1,
                            f"Discarded partial SCIP index ({plat}, exit {proc.returncode}): {summary[:200]}",
                        )
                    )
                    if self.strict_scip:
                        raise RuntimeError(f"ERR_PYREFLY_SCIP_FAILED ({plat}, exit {proc.returncode}): {summary[:200]}")
                    return []
                if not scip_out.is_file() or scip_out.stat().st_size == 0:
                    events.append(SecurityEvent("scip_overlay_degraded", "pyrefly_empty_scip_output", "<root>", 1, "Empty SCIP index"))
                    if self.strict_scip:
                        raise RuntimeError("ERR_PYREFLY_EMPTY_SCIP_OUTPUT")
                    return []
                try:
                    decoded_docs = decode_scip_documents(scip_out.read_bytes())
                except ValueError as exc:
                    events.append(SecurityEvent("scip_overlay_degraded", "scip_protobuf_decode_error", "<root>", 1, str(exc)))
                    if self.strict_scip:
                        raise RuntimeError(str(exc)) from exc
                    return []
                if not decoded_docs:
                    events.append(
                        SecurityEvent("scip_overlay_degraded", "pyrefly_zero_documents_indexed", "<root>", 1, f"Zero SCIP documents ({plat})")
                    )
                    if self.strict_scip:
                        raise RuntimeError(f"ERR_PYREFLY_ZERO_DOCUMENTS_INDEXED ({plat})")
                    return []
                all_docs.extend(decoded_docs)

        return all_docs

    def select_context(self) -> ContextSelectionBundle:
        events: list[SecurityEvent] = []
        commit_sha, is_dirty, vcs_type, discovered = discover_and_resolve_atomic_context(
            self.project_root,
            allow_dirty_worktree=self.allow_dirty_worktree,
        )

        # AST Pass: extract top-level symbols + spans, module-scoped export tables, and @no_type_check
        symbols: list[tuple[str, str, str, ast.AST, int, int]] = []  # (cid, rel, sym_name, node, start_1b, end_1b)
        mod_exports: dict[str, dict[str, str]] = {}  # module_dot_path -> {symbol_name: cid}
        fn_return_type_by_cid: dict[str, str] = {}   # fn_cid -> return_class_name
        trees_by_file: dict[str, ast.Module] = {}
        neutralize_lines_by_file: dict[str, set[int]] = {}

        for rel_posix, raw_b in discovered:
            txt = raw_b.decode("utf-8-sig")
            tree = ast.parse(txt)
            trees_by_file[rel_posix] = tree

            ntc_hits, ntc_lines = detect_no_type_check_ast(tree)
            if ntc_lines:
                neutralize_lines_by_file[rel_posix] = ntc_lines
            for ln_no, qname in ntc_hits:
                events.append(
                    SecurityEvent(
                        "type_check_suppression_notice",
                        "no_type_check_decorator",
                        rel_posix,
                        ln_no,
                        f"@no_type_check detected on '{qname}'",
                    )
                )

            mod_dot = rel_posix[:-3].replace("/", ".")
            if mod_dot.endswith(".__init__"):
                mod_dot = mod_dot[:-9]
            exports_here = mod_exports.setdefault(mod_dot, {})

            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    cid = f"{rel_posix}::{stmt.name}"
                    dec_lines = [d.lineno for d in stmt.decorator_list if hasattr(d, "lineno")]
                    start_1b = max(1, min([stmt.lineno, *dec_lines]))
                    end_1b = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                    symbols.append((cid, rel_posix, stmt.name, stmt, start_1b, end_1b))
                    exports_here[stmt.name] = cid
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and isinstance(stmt.returns, ast.Name):
                        fn_return_type_by_cid[cid] = stmt.returns.id

        scip_docs = self._run_pyrefly_scip(discovered, neutralize_lines_by_file, events)
        symbol_spans = [(cid, rel_p, s1b, e1b) for cid, rel_p, _snm, _nd, s1b, e1b in symbols]
        edges = compute_span_scoped_scip_edges(scip_docs, symbol_spans)

        # Scoped AST overlay (intra-module + explicitly imported symbols ONLY — zero global name collision)
        file_scope_bindings: dict[str, dict[str, str]] = {}
        file_mod_aliases: dict[str, dict[str, str]] = {}
        for rel_posix, tree in trees_by_file.items():
            mod_dot = rel_posix[:-3].replace("/", ".")
            if mod_dot.endswith(".__init__"):
                mod_dot = mod_dot[:-9]
            local_map = dict(mod_exports.get(mod_dot, {}))
            mod_alias_map: dict[str, str] = {}
            pkg_parts = mod_dot.split(".")[:-1] if "." in mod_dot else []

            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for al in stmt.names:
                        if al.name in mod_exports:
                            mod_alias_map[al.asname or al.name.split(".")[0]] = al.name
                elif isinstance(stmt, ast.ImportFrom):
                    target_mod = stmt.module or ""
                    if stmt.level > 0:
                        base_parts = pkg_parts[: max(0, len(pkg_parts) - (stmt.level - 1))]
                        target_mod = ".".join([*base_parts, target_mod]).strip(".")
                    target_exports = mod_exports.get(target_mod, {})
                    for al in stmt.names:
                        if al.name == "*":
                            local_map.update(target_exports)
                        elif al.name in target_exports:
                            local_map[al.asname or al.name] = target_exports[al.name]
                        elif f"{target_mod}.{al.name}".strip(".") in mod_exports:
                            mod_alias_map[al.asname or al.name] = f"{target_mod}.{al.name}".strip(".")

            file_scope_bindings[rel_posix] = local_map
            file_mod_aliases[rel_posix] = mod_alias_map

        for cid, rel_posix, _sname, node, _s1b, _e1b in symbols:
            scope_map = file_scope_bindings.get(rel_posix, {})
            m_aliases = file_mod_aliases.get(rel_posix, {})
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    tgt_cid = scope_map.get(sub.id)
                    if tgt_cid and tgt_cid != cid:
                        edges[cid].add(tgt_cid)
                elif isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                    ref_mod = m_aliases.get(sub.value.id)
                    if ref_mod:
                        tgt_cid = mod_exports.get(ref_mod, {}).get(sub.attr)
                        if tgt_cid and tgt_cid != cid:
                            edges[cid].add(tgt_cid)
                elif (
                    isinstance(sub, ast.Attribute)
                    and isinstance(sub.value, ast.Call)
                    and isinstance(sub.value.func, ast.Name)
                ):
                    callee_cid = scope_map.get(sub.value.func.id)
                    ret_cls_name = fn_return_type_by_cid.get(callee_cid or "")
                    if ret_cls_name and callee_cid:
                        callee_file = callee_cid.split("::", 1)[0]
                        cls_cid = file_scope_bindings.get(callee_file, {}).get(ret_cls_name) or scope_map.get(ret_cls_name)
                        if cls_cid and cls_cid != cid:
                            edges[cid].add(cls_cid)

        raw_by_rel = dict(discovered)
        envelopes: list[ProvenanceEnvelope] = []
        for cid, rel_posix, sym_name, _node, start_ln, end_ln in sorted(symbols, key=lambda x: x[0]):
            src_lines = raw_by_rel[rel_posix].decode("utf-8-sig").splitlines()
            snippet = "\n".join(src_lines[start_ln - 1 : end_ln])

            det_nonce = hmac.new(
                b"SMARD-CONTEXT-DETERMINISTIC-NONCE-v1",
                f"{self.repository_name}\0{commit_sha}\0{cid}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:32]

            gk_env = gk.seal_external_evidence_envelope(
                raw_content=snippet,
                repository=self.repository_name,
                revision_sha40=commit_sha,
                path=rel_posix,
                symbol=sym_name,
                queried_at=self.queried_at,
                selection_reason="deterministic_scip_ast_v1",
                nonce_hex=det_nonce,
                vcs_type=vcs_type,
            )
            rendered_blk = gk_env["rendered_block"]
            sanitized_body = "\n".join(rendered_blk.splitlines()[1:-1])
            envelopes.append(
                ProvenanceEnvelope(
                    nonce=det_nonce,
                    repository=self.repository_name,
                    commit_sha=commit_sha,
                    path=rel_posix,
                    symbol=sym_name,
                    queried_at=self.queried_at,
                    selection_reason="deterministic_scip_ast_v1",
                    sanitized_content=sanitized_body,
                    rendered_block=rendered_blk,
                    envelope_mac=gk_env["envelope_mac"],
                    gatekeeper_envelope=gk_env,
                )
            )

        rendered_text = "\n\n".join(e.rendered_block for e in envelopes)
        sorted_edges = {k: sorted(v) for k, v in sorted(edges.items())}
        return ContextSelectionBundle(
            repository=self.repository_name,
            commit_sha=commit_sha,
            worktree_dirty=is_dirty,
            envelopes=envelopes,
            rendered_text=rendered_text,
            graph_edges=sorted_edges,
            security_events=events,
            vcs_type=vcs_type,
        )
