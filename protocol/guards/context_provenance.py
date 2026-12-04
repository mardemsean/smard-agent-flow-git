"""
Context Provenance Envelope & Fail-Closed SCIP/AST Selector Guard (protocol/guards/context_provenance.py).

Fixes all C10, R09, and Leader-1 adversarial findings:
1. Clean-worktree provenance binding (`resolve_verified_worktree_revision`):
   - Uses `git rev-parse --show-toplevel` (supporting git worktrees and monorepo subdirectories)
     plus `git status --porcelain=v1 -z --untracked-files=all`.
   - Fails closed (`ERR_DIRTY_WORKTREE_PROVENANCE`) by default (`allow_dirty_worktree=False`)
     whenever uncommitted/staged/untracked files exist so dirty disk content NEVER impersonates `HEAD`.
   - When `allow_dirty_worktree=True` or in non-Git snapshots, derives a deterministic content-addressed
     40-hex manifest digest over `(HEAD, sorted(rel_posix, sha256(bytes)))` guaranteed `!= HEAD`.
2. Full rendered `[EVIDENCE ...]` header & HMAC verification (`verify_provenance_bundle`):
   - Requires `envelopes` by default (`envelopes=None` raises `ValueError`).
   - Captures all 7 header attributes (`nonce`, `repo`, `sha`, `path`, `symbol`, `queried_at`, `reason`)
     directly from `rendered_text` WITHOUT unescaping `\"`/`\\` (preserving exact parity with
     `smard_gatekeeper._sanitize_header_attr`), checks exact `raw_block == env.rendered_block`,
     and recomputes `_compute_envelope_mac` over the parsed `rendered_text` payload!
3. Fail-closed `ty` / `pyrefly` SCIP & `@no_type_check` + `--python-platform` handling:
   - Missing `ty` returns `passed=False, exit_code=2` (`ERR_TY_BINARY_UNAVAILABLE`).
   - Non-zero `pyrefly --report-scip` exit code discards partial `.scip` output, records an explicit
     `SecurityEvent`, and fails closed when `strict_scip=True` (default).
   - Detects `@no_type_check` / `@typing.no_type_check`, records a `SecurityEvent`, resolves chained
     return-type method calls (`factory().method()`) via AST return annotations, and neutralizes
     `@no_type_check` line-preservingly in an ephemeral staging copy for SCIP indexing.
   - Pins explicit `--python-version` and `--python-platform` across `ty` (`"all"` default) and
     `pyrefly` (unioning `("linux", "win32")` in canonical sorted order when `"all"`), plus
     deterministic HMAC nonces so context bundles are 100% bit-for-bit reproducible across OSes!
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

ALLOWED_PYTHON_PLATFORMS: frozenset[str] = frozenset({"all", "win32", "linux", "darwin"})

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


def _compute_content_manifest_digest(files: list[tuple[str, bytes]], prefix_tag: str) -> str:
    h = hashlib.sha256(prefix_tag.encode("utf-8") + b"\x00")
    for rel_posix, raw in sorted(files, key=lambda x: x[0]):
        h.update(rel_posix.encode("utf-8") + b"\x00")
        h.update(hashlib.sha256(raw).digest() + b"\x00")
    return h.hexdigest()[:40]


def resolve_verified_worktree_revision(
    project_root: pathlib.Path,
    discovered_files: list[tuple[str, bytes]],
    *,
    allow_dirty_worktree: bool = False,
) -> tuple[str, bool]:
    """
    Return `(revision_sha40, is_dirty)`.
    Raises `ValueError("ERR_DIRTY_WORKTREE_PROVENANCE: ...")` if inside a Git worktree with
    any staged, unstaged, deleted, or untracked files when `allow_dirty_worktree=False`.
    """
    p_top = subprocess.run(
        ["git", "-C", str(project_root), "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if p_top.returncode != 0:
        # Non-Git directory: compute exact content-addressed 40-hex snapshot digest
        return _compute_content_manifest_digest(discovered_files, "smard-nongit-snapshot-v1"), False

    p_head = subprocess.run(
        ["git", "-C", str(project_root), "rev-parse", "--verify", "HEAD^{commit}"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    if p_head.returncode != 0:
        raise ValueError("ERR_UNBORN_GIT_HEAD: Git repository has no committed HEAD")
    head_sha = p_head.stdout.strip().lower()

    p_status = subprocess.run(
        ["git", "-C", str(project_root), "-c", "core.quotePath=false", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        capture_output=True, check=False,
    )
    if p_status.returncode != 0:
        raise ValueError("ERR_GIT_STATUS_FAILED: Unable to verify worktree cleanliness")

    is_dirty = len(p_status.stdout.strip(b"\x00")) > 0
    if is_dirty:
        if not allow_dirty_worktree:
            raise ValueError(
                "ERR_DIRTY_WORKTREE_PROVENANCE: Working tree has uncommitted or untracked changes; "
                "cannot attribute dirty disk files to clean HEAD SHA-40."
            )
        dirty_digest = _compute_content_manifest_digest(discovered_files, f"smard-dirty-worktree-v1::{head_sha}")
        if dirty_digest == head_sha:
            dirty_digest = hashlib.sha256(head_sha.encode("ascii")).hexdigest()[:40]
        return dirty_digest, True

    # Double-check that every discovered file matches exact `HEAD:<rel_from_toplevel>` bytes
    top_real = pathlib.Path(p_top.stdout.strip()).resolve()
    proj_real = project_root.resolve()
    sub_prefix = proj_real.relative_to(top_real).as_posix()
    for rel_posix, disk_bytes in discovered_files:
        git_rel = f"{sub_prefix}/{rel_posix}".lstrip("./") if sub_prefix != "." else rel_posix
        p_blob = subprocess.run(
            ["git", "-C", str(project_root), "show", f"HEAD:{git_rel}"],
            capture_output=True, check=False,
        )
        blob_matches = p_blob.returncode == 0 and (
            p_blob.stdout == disk_bytes
            or p_blob.stdout.replace(b"\r\n", b"\n") == disk_bytes.replace(b"\r\n", b"\n")
        )
        if not blob_matches:
            if not allow_dirty_worktree:
                raise ValueError(f"ERR_DIRTY_WORKTREE_PROVENANCE: File '{rel_posix}' diverges from HEAD blob")
            return _compute_content_manifest_digest(discovered_files, f"smard-dirty-worktree-v1::{head_sha}"), True

    return head_sha, False


def verify_provenance_bundle(
    rendered_text: str,
    envelopes: list[ProvenanceEnvelope] | None,
) -> list[dict[str, str]]:
    """
    Cryptographically verify rendered `[EVIDENCE ...]` blocks end-to-end against `envelopes`:
    - Rejects `envelopes=None`.
    - Parses all 7 header attributes from `rendered_text` without unescaping wire strings.
    - Verifies exact `raw_block == env_obj.rendered_block` AND recomputes HMAC-SHA256 directly
      from the parsed `rendered_text` payload!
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
                "type": "git",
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


def _is_no_type_check_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name) and dec.id == "no_type_check":
        return True
    if isinstance(dec, ast.Attribute) and dec.attr == "no_type_check":
        return True
    return False


def _extract_scip_strings(raw_scip: bytes) -> list[str]:
    """Deterministically extract printable SCIP symbol strings (`.../...#...`) from protobuf bytes."""
    return sorted(
        set(
            m.group(0).decode("utf-8", errors="ignore")
            for m in re.finditer(rb"scip-python [^\x00-\x1f\x7f-\xff]{6,200}", raw_scip)
        )
    )


class DeterministicScipContextSelector:
    """
    Fail-closed Python AST + `pyrefly` SCIP + `ty` static type selector with deterministic
    cross-OS `--python-platform` pinning and `@no_type_check` resilience.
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

        self.project_root = project_root.resolve()
        self.repository_name = repository_name
        self.queried_at = queried_at
        self.allow_dirty_worktree = allow_dirty_worktree
        self.enable_scip_overlay = enable_scip_overlay
        self.strict_scip = strict_scip
        self.python_platform = python_platform
        self.python_version = python_version

        venv_bin = pathlib.Path(sys.executable).resolve().parent
        exe_suf = ".exe" if sys.platform == "win32" else ""
        self.ty_exe = ty_exe if ty_exe is not None else (venv_bin / f"ty{exe_suf}")
        self.pyrefly_exe = pyrefly_exe if pyrefly_exe is not None else (venv_bin / f"pyrefly{exe_suf}")

    def check_types_fast(self) -> TypeCheckResult:
        """Execute `ty check` fail-closed (`passed=False, exit_code=2` if `ty` binary is unavailable)."""
        if not self.ty_exe.is_file():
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
        has_no_type_check: bool,
        events: list[SecurityEvent],
    ) -> list[str]:
        if not self.enable_scip_overlay:
            return []
        if not self.pyrefly_exe.is_file():
            w = shutil.which("pyrefly") or shutil.which("pyrefly.exe")
            if w:
                self.pyrefly_exe = pathlib.Path(w)
            else:
                events.append(
                    SecurityEvent("scip_overlay_degraded", "pyrefly_binary_unavailable", "<root>", 1, f"Missing {self.pyrefly_exe}")
                )
                if self.strict_scip:
                    raise RuntimeError(f"ERR_PYREFLY_BINARY_UNAVAILABLE: {self.pyrefly_exe}")
                return []

        platforms = ("linux", "win32") if self.python_platform == "all" else (self.python_platform,)
        all_symbols: set[str] = set()

        with tempfile.TemporaryDirectory(prefix="smard_scip_stage_") as td:
            stage_root = pathlib.Path(td) / "proj"
            stage_root.mkdir(parents=True, exist_ok=True)
            for rel_posix, raw_b in py_files:
                src_txt = raw_b.decode("utf-8-sig")
                if has_no_type_check:
                    # Line-preserving neutralization of @no_type_check for SCIP edge recovery
                    out_lines: list[str] = []
                    for ln in src_txt.splitlines():
                        if re.match(r"^\s*@(?:typing\.)?no_type_check\b", ln):
                            out_lines.append("# [no_type_check_neutralized_for_scip]")
                        else:
                            out_lines.append(ln)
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
                all_symbols.update(_extract_scip_strings(scip_out.read_bytes()))

        return sorted(all_symbols)

    def select_context(self) -> ContextSelectionBundle:
        events: list[SecurityEvent] = []
        discovered: list[tuple[str, bytes]] = []
        for child in sorted(self.project_root.rglob("*.py")):
            if "__pycache__" in child.parts or any(p.startswith(".") for p in child.relative_to(self.project_root).parts):
                continue
            rel = child.relative_to(self.project_root).as_posix()
            discovered.append((rel, child.read_bytes()))

        commit_sha, is_dirty = resolve_verified_worktree_revision(
            self.project_root,
            discovered,
            allow_dirty_worktree=self.allow_dirty_worktree,
        )

        # AST Pass: extract top-level symbols, return annotations, class methods, and @no_type_check
        symbols: list[tuple[str, str, str, ast.AST]] = []  # (chunk_id, rel, sym_name, node)
        fn_return_type: dict[str, str] = {}  # sym_name -> return_class_name
        class_to_chunk: dict[str, str] = {}
        func_to_chunk: dict[str, str] = {}
        has_no_type_check = False

        for rel_posix, raw_b in discovered:
            txt = raw_b.decode("utf-8-sig")
            tree = ast.parse(txt)
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    cid = f"{rel_posix}::{stmt.name}"
                    symbols.append((cid, rel_posix, stmt.name, stmt))
                    if any(_is_no_type_check_decorator(d) for d in stmt.decorator_list):
                        has_no_type_check = True
                        events.append(
                            SecurityEvent(
                                "type_check_suppression_notice",
                                "no_type_check_decorator",
                                rel_posix,
                                stmt.lineno,
                                f"@no_type_check detected on '{stmt.name}'",
                            )
                        )
                    if isinstance(stmt, ast.ClassDef):
                        class_to_chunk[stmt.name] = cid
                    else:
                        func_to_chunk[stmt.name] = cid
                        if isinstance(stmt.returns, ast.Name):
                            fn_return_type[stmt.name] = stmt.returns.id

        scip_syms = self._run_pyrefly_scip(discovered, has_no_type_check, events)

        # Build deterministic graph edges (AST name calls + AST factory().method() fallback + SCIP symbols)
        edges: dict[str, set[str]] = {cid: set() for cid, _, _, _ in symbols}
        for cid, _rel, _sname, node in symbols:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    if sub.id in func_to_chunk and func_to_chunk[sub.id] != cid:
                        edges[cid].add(func_to_chunk[sub.id])
                    if sub.id in class_to_chunk and class_to_chunk[sub.id] != cid:
                        edges[cid].add(class_to_chunk[sub.id])
                elif (
                    isinstance(sub, ast.Attribute)
                    and isinstance(sub.value, ast.Call)
                    and isinstance(sub.value.func, ast.Name)
                ):
                    callee = sub.value.func.id
                    ret_cls = fn_return_type.get(callee)
                    if ret_cls and ret_cls in class_to_chunk and class_to_chunk[ret_cls] != cid:
                        edges[cid].add(class_to_chunk[ret_cls])

            for s_sym in scip_syms:
                for cls_name, cls_cid in class_to_chunk.items():
                    if f"/{cls_name}#" in s_sym and cls_cid != cid:
                        edges[cid].add(cls_cid)

        # Seal deterministic provenance envelopes (HMAC-derived deterministic nonce!)
        raw_by_rel = dict(discovered)
        envelopes: list[ProvenanceEnvelope] = []
        for cid, rel_posix, sym_name, node in sorted(symbols, key=lambda x: x[0]):
            src_lines = raw_by_rel[rel_posix].decode("utf-8-sig").splitlines()
            start_ln = max(1, getattr(node, "lineno", 1))
            end_ln = getattr(node, "end_lineno", start_ln) or start_ln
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
        )
