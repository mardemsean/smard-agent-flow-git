#!/usr/bin/env python3
"""Speculative Semantic Merge Queue with Binary Bisection over `git merge-tree --write-tree --messages`.

Wave 3B Converged Architecture (`c08_mergetree_semantic_queue_fresh_params`) closing all
4 False Negatives and 4 False Positives discovered in Adversarial Suite Adv08 while adding
speculative batch merging with binary bisection and pure in-memory Python 3.14 AST static
semantic verification:

1. Speculative Batch & Binary Bisection (`process_speculative_batch`):
   - Evaluates a batch of `N` concurrent PRs speculatively in memory via
     `git merge-tree --write-tree --messages` + ephemeral `git commit-tree`.
   - When the entire batch is structurally, filesystem-, AST-, and verification-clean,
     all `N` PRs are promoted in a single verified pass preserving 100% of original PR
     commit SHAs and SSH/GPG signatures (`--no-ff` two-parent merge topology).
   - When a batch fails any invariant, deterministic binary bisection (`mid = len // 2`)
     splits the queue in strict FIFO priority order, isolating and expelling ONLY the
     culprit PR(s) while promoting all remaining compatible PRs without starvation.
2. Pure In-Memory NTFS / Win32 / Submodule Tree Audit (`git ls-tree -r -z`):
   - Detects file and directory-prefix case-folding collisions (including trailing-dot
     and trailing-space canonicalized collisions).
   - Rejects Win32 reserved device filenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`,
     `LPT1..9`, with or without extensions) in ANY path segment regardless of
     `core.protectNTFS`.
   - Rejects NTFS trailing-dot / trailing-space segments and illegal Win32 characters
     (`<>:"|?*`, control bytes `< 0x20`) BEFORE worktree checkout or promotion.
   - Rejects orphan `160000` submodule gitlinks whose path is missing or lacks a valid
     `url` in `.gitmodules` inside the merged tree.
3. Pure In-Memory Python 3.14 Static AST Semantic Verifier (`git cat-file --batch` + `ast`):
   - Syntax check across all `.py` files in the merged tree (UTF-8 BOM tolerant).
   - Exact case-sensitive internal module import resolution (`AST_MISSING_MODULE` /
     `AST_CASE_MISMATCH_MODULE`) and symbol resolution (`AST_MISSING_SYMBOL`).
   - Exact Python call-binding arity & signature validation (`AST_ARITY_TOO_MANY_POS`,
     `AST_UNEXPECTED_KEYWORD`, `AST_POSONLY_AS_KEYWORD`, `AST_MULTIPLE_VALUES_FOR_ARG`,
     `AST_MISSING_REQUIRED_ARG`, `AST_MISSING_REQUIRED_KWONLY`, `AST_MISSING_METHOD`)
     covering functions, `async def`, `@dataclass` constructors, explicit `__init__`,
     `@classmethod`, `@staticmethod`, module-qualified calls, and typed/local instances.
   - Exact case-sensitive resource-path verification (`CONFLICT_CASE_SENSITIVE_RESOURCE`)
     catching `git mv` case-only renames on non-Python files (JSON/YAML/MD) referenced
     via `Path(...)`, `Path / "lit"`, `open("lit")`, or `os.path.join(...)`.
4. Zero-FP Production Hardening:
   - Default `pytest` exit code `5` (`EXIT_NOTESTSCOLLECTED`) accepted on docs-only repos
     that have zero test files in both base and merged trees.
   - Windows-safe `--verify-cmd` tokenization preserving backslashes (`posix=False`).
   - Disjoint primary-index promotion via atomic `git update-ref` + scoped path checkout
     preserving unrelated staged operator WIP without unhandled `RuntimeError`.
   - Dead-PID stale lockfile detection & atomic reaping in `FileQueueLock`.

100% self-contained: all paths resolved via `Path(__file__).resolve()`.
License: MIT.
"""

from __future__ import annotations

import argparse
import ast
import configparser
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, Sequence
import uuid

SCRIPT_PATH = Path(__file__).resolve()

# Structured exit codes
EXIT_PROMOTED = 0
EXIT_VERIFICATION_FAILED = 1
EXIT_STRUCTURAL_CONFLICT = 10
EXIT_NTFS_CASE_CONFLICT = 11
EXIT_LOCK_TIMEOUT = 12
EXIT_ORPHAN_SUBMODULE = 13
EXIT_WIN32_PATH_HAZARD = 14
EXIT_SEMANTIC_AST_SKEW = 15
EXIT_CASE_RESOURCE_SKEW = 16
EXIT_WORKTREE_BUSY = 17
EXIT_MATERIALIZE_ERROR = 18

GIT_INHERITED_ENV_VARS: tuple[str, ...] = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
)

WIN32_RESERVED_STEMS: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "conin$",
        "conout$",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

WIN32_ILLEGAL_CHARS: frozenset[str] = frozenset('<>:"|?*\\')
STDLIB_NAMES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", ()))


def _sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return process environment stripped of inherited Git hook variables."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_INHERITED_ENV_VARS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _run_cmd(
    cmd: Sequence[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=env if env is not None else _sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )


def _run_cmd_bytes(
    cmd: Sequence[str],
    cwd: Path,
    input_bytes: bytes = b"",
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=env if env is not None else _sanitized_env(),
        input=input_bytes,
        capture_output=True,
        timeout=timeout_s,
        check=False,
    )


def _rmtree_ntfs_safe(target: Path, retries: int = 5, base_delay_s: float = 0.04) -> None:
    """Remove directory tree with bounded backoff for transient Windows NTFS handles."""
    for attempt in range(retries):
        if not target.exists():
            return
        try:
            shutil.rmtree(target)
            return
        except OSError:
            if attempt == retries - 1:
                shutil.rmtree(target, ignore_errors=True)
                return
            time.sleep(base_delay_s * (attempt + 1))


def parse_verify_command(cmd_str: str, is_windows: bool | None = None) -> list[str]:
    """Parse CLI `--verify-cmd` string safely without stripping Windows backslashes."""
    win = (os.name == "nt") if is_windows is None else is_windows
    if not win:
        return shlex.split(cmd_str, posix=True)
    raw_tokens = shlex.split(cmd_str, posix=False)
    cleaned: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
            cleaned.append(tok[1:-1])
        else:
            cleaned.append(tok)
    return cleaned


def _is_pid_alive(pid: int) -> bool:
    """Return True if OS process `pid` is currently alive."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            # ERROR_ACCESS_DENIED (5) means process exists under another privilege level
            return ctypes.get_last_error() == 5 or kernel32.GetLastError() == 5
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class FileQueueLock:
    """Atomic exclusive lockfile with dead-PID stale lock detection and reaping."""

    def __init__(
        self,
        lock_path: Path,
        timeout_s: float = 15.0,
        poll_interval_s: float = 0.02,
        corrupt_grace_s: float = 5.0,
    ) -> None:
        self.lock_path = lock_path
        self.timeout_s = timeout_s
        self.poll_interval_s = poll_interval_s
        self.corrupt_grace_s = corrupt_grace_s
        self._acquired = False
        self.reaped_stale_lock = False

    def _try_reap_stale(self) -> bool:
        try:
            raw = self.lock_path.read_text(encoding="utf-8")
        except OSError:
            return False
        try:
            data = json.loads(raw)
            holder_pid = int(data.get("pid", -1))
        except (ValueError, TypeError, AttributeError):
            try:
                age = time.time() - self.lock_path.stat().st_mtime
            except OSError:
                return False
            if age < self.corrupt_grace_s:
                return False
            holder_pid = -1

        if holder_pid > 0 and _is_pid_alive(holder_pid):
            return False

        try:
            self.lock_path.unlink(missing_ok=True)
            self.reaped_stale_lock = True
            return True
        except OSError:
            return False

    def __enter__(self) -> FileQueueLock:
        deadline = time.perf_counter() + self.timeout_s
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    payload = json.dumps({"pid": os.getpid(), "ts": time.time()})
                    os.write(fd, payload.encode("utf-8"))
                finally:
                    os.close(fd)
                self._acquired = True
                return self
            except FileExistsError:
                if self._try_reap_stale():
                    continue
                if time.perf_counter() >= deadline:
                    raise TimeoutError(f"Timed out acquiring merge queue lock: {self.lock_path.name}")
                time.sleep(self.poll_interval_s)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            try:
                self.lock_path.unlink(missing_ok=True)
            finally:
                self._acquired = False


# ============================================================================
# Data Structures
# ============================================================================


@dataclass(frozen=True, slots=True)
class TreeEntry:
    mode: str
    obj_type: str
    obj_sha: str
    path: str


@dataclass(frozen=True, slots=True)
class SemanticViolation:
    code: str
    file_path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class StageTiming:
    merge_tree_ms: float = 0.0
    tree_audit_ms: float = 0.0
    ast_check_ms: float = 0.0
    worktree_materialize_ms: float = 0.0
    verification_suite_ms: float = 0.0
    promote_merge_ms: float = 0.0
    cleanup_ms: float = 0.0
    total_ms: float = 0.0

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


@dataclass(slots=True)
class QueueDecision:
    pr_ref: str
    target_branch: str
    main_before_sha: str
    main_after_sha: str
    pr_tip_sha: str
    merged_tree_sha: str | None
    ephemeral_commit_sha: str | None
    status: str
    exit_code: int
    conflict_details: str = ""
    case_collisions: list[tuple[str, str]] = field(default_factory=list)
    win32_hazards: list[str] = field(default_factory=list)
    orphan_submodules: list[str] = field(default_factory=list)
    semantic_violations: list[dict[str, Any]] = field(default_factory=list)
    suite_returncode: int | None = None
    suite_stdout: str = ""
    suite_stderr: str = ""
    worktree_dirty_before_gate: str = ""
    worktree_dirty_after_gate: str = ""
    preserved_pr_commit_shas: list[str] = field(default_factory=list)
    reaped_stale_lock: bool = False
    timings: StageTiming = field(default_factory=StageTiming)

    @property
    def promoted(self) -> bool:
        return self.exit_code == EXIT_PROMOTED and self.status == "PROMOTED"

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["case_collisions"] = [list(pair) for pair in self.case_collisions]
        return payload


@dataclass(slots=True)
class BatchQueueReport:
    target_branch: str
    main_before_sha: str
    main_after_sha: str
    queued_prs: list[str]
    promoted_prs: list[str]
    expelled_prs: list[str]
    decisions: list[QueueDecision]
    speculative_checks: int
    bisection_splits: int
    total_ms: float
    reaped_stale_lock: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_branch": self.target_branch,
            "main_before_sha": self.main_before_sha,
            "main_after_sha": self.main_after_sha,
            "queued_prs": list(self.queued_prs),
            "promoted_prs": list(self.promoted_prs),
            "expelled_prs": list(self.expelled_prs),
            "decisions": [d.to_dict() for d in self.decisions],
            "speculative_checks": self.speculative_checks,
            "bisection_splits": self.bisection_splits,
            "total_ms": self.total_ms,
            "reaped_stale_lock": self.reaped_stale_lock,
        }


# ============================================================================
# Pure In-Memory Tree Audits (NTFS Case, Win32 Hazards, Orphan Submodules)
# ============================================================================


def _ntfs_canonical_segment(segment: str) -> str:
    """Normalize a path segment the way Win32/NTFS canonicalizes it (strip trailing dots/spaces + casefold)."""
    return segment.rstrip(". ").casefold()


def detect_case_folding_collisions(paths: Sequence[str]) -> list[tuple[str, str]]:
    """Detect distinct POSIX tree paths (files or directory prefixes) colliding on NTFS/APFS."""
    seen_files: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    collisions: list[tuple[str, str]] = []
    recorded: set[tuple[str, str]] = set()

    for raw_path in sorted(paths):
        parts = raw_path.split("/")
        for depth in range(1, len(parts)):
            dir_prefix = "/".join(parts[:depth])
            folded_dir = "/".join(_ntfs_canonical_segment(p) for p in parts[:depth])
            existing_dir = seen_dirs.get(folded_dir)
            if existing_dir is None:
                seen_dirs[folded_dir] = dir_prefix
            elif existing_dir != dir_prefix:
                pair = (existing_dir, dir_prefix) if existing_dir < dir_prefix else (dir_prefix, existing_dir)
                if pair not in recorded:
                    recorded.add(pair)
                    collisions.append(pair)

        folded_full = "/".join(_ntfs_canonical_segment(p) for p in parts)
        existing_file = seen_files.get(folded_full)
        if existing_file is None:
            seen_files[folded_full] = raw_path
        elif existing_file != raw_path:
            pair = (existing_file, raw_path) if existing_file < raw_path else (raw_path, existing_file)
            if pair not in recorded:
                recorded.add(pair)
                collisions.append(pair)

    return collisions


def detect_win32_path_hazards(paths: Sequence[str]) -> list[str]:
    """Detect Win32/NTFS illegal filenames: reserved device names, trailing dots/spaces, illegal chars."""
    hazards: list[str] = []
    for raw_path in sorted(paths):
        parts = raw_path.split("/")
        for seg in parts:
            if not seg:
                hazards.append(f"EMPTY_SEGMENT:{raw_path}")
                break
            if seg.endswith(".") or seg.endswith(" "):
                hazards.append(f"TRAILING_DOT_OR_SPACE:{raw_path}")
                break
            if any((ord(ch) < 0x20 or ch in WIN32_ILLEGAL_CHARS) for ch in seg):
                hazards.append(f"ILLEGAL_WIN32_CHAR:{raw_path}")
                break
            # Win32 checks stem before the FIRST dot after stripping trailing dots/spaces
            stripped = seg.rstrip(". ")
            base_stem = stripped.split(".", 1)[0].lower()
            if base_stem in WIN32_RESERVED_STEMS:
                hazards.append(f"WIN32_RESERVED_DEVICE:{raw_path}")
                break
    return hazards


def parse_gitmodules_entries(gitmodules_text: str) -> dict[str, str]:
    """Parse `.gitmodules` INI content into `{path: url}` mapping."""
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(gitmodules_text)
    except configparser.Error:
        return {}
    result: dict[str, str] = {}
    for section in parser.sections():
        if section.strip().startswith("submodule "):
            sub_path = parser.get(section, "path", fallback="").strip()
            sub_url = parser.get(section, "url", fallback="").strip()
            if sub_path:
                result[sub_path] = sub_url
    return result


def detect_orphan_submodules(
    entries: Sequence[TreeEntry],
    gitmodules_content: str | None,
) -> list[str]:
    """Verify every `160000` gitlink entry has a valid path & non-empty URL in `.gitmodules`."""
    gitlinks = [e for e in entries if e.mode == "160000"]
    if not gitlinks:
        return []
    if gitmodules_content is None:
        return [f"MISSING_GITMODULES:{e.path}@{e.obj_sha[:12]}" for e in gitlinks]

    declared = parse_gitmodules_entries(gitmodules_content)
    orphans: list[str] = []
    for entry in gitlinks:
        url = declared.get(entry.path)
        if url is None:
            orphans.append(f"UNDECLARED_SUBMODULE:{entry.path}@{entry.obj_sha[:12]}")
        elif not url or any(ord(ch) < 0x20 for ch in url):
            orphans.append(f"INVALID_SUBMODULE_URL:{entry.path}@{entry.obj_sha[:12]}")
    return orphans


# ============================================================================
# Pure In-Memory Python 3.14 Static AST Semantic Verifier
# ============================================================================


@dataclass(frozen=True, slots=True)
class FunctionSig:
    name: str
    posonly: tuple[str, ...]
    regular: tuple[str, ...]
    num_defaults: int
    has_vararg: bool
    kwonly: tuple[str, ...]
    kwonly_required: frozenset[str]
    has_kwarg: bool


@dataclass(slots=True)
class ClassInfo:
    name: str
    methods: dict[str, FunctionSig | None] = field(default_factory=dict)
    static_methods: set[str] = field(default_factory=set)
    class_methods: set[str] = field(default_factory=set)
    properties: set[str] = field(default_factory=set)
    attributes: set[str] = field(default_factory=set)
    init_sig: FunctionSig | None = None
    bases: list[str] = field(default_factory=list)
    has_dynamic_getattr: bool = False
    is_dataclass: bool = False


@dataclass(slots=True)
class ModuleInfo:
    module_name: str
    rel_path: str
    is_package: bool
    tree: ast.Module
    defined_symbols: set[str] = field(default_factory=set)
    functions: dict[str, FunctionSig | None] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    from_imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    mod_imports: dict[str, str] = field(default_factory=dict)
    has_star_import: bool = False
    has_dynamic_getattr: bool = False


def _decorator_name(dec: ast.expr) -> str:
    if isinstance(dec, ast.Name):
        return dec.id
    if isinstance(dec, ast.Attribute):
        return dec.attr
    if isinstance(dec, ast.Call):
        return _decorator_name(dec.func)
    return ""


def _extract_function_sig(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    drop_first_arg: bool = False,
) -> FunctionSig:
    args = node.args
    posonly = [a.arg for a in args.posonlyargs]
    regular = [a.arg for a in args.args]
    num_defaults = len(args.defaults)

    if drop_first_arg:
        if posonly:
            posonly = posonly[1:]
        elif regular:
            regular = regular[1:]
        total_pos = len(posonly) + len(regular)
        if num_defaults > total_pos:
            num_defaults = total_pos

    kwonly = [a.arg for a in args.kwonlyargs]
    kwonly_required = frozenset(
        a.arg for a, default in zip(args.kwonlyargs, args.kw_defaults) if default is None
    )
    return FunctionSig(
        name=node.name,
        posonly=tuple(posonly),
        regular=tuple(regular),
        num_defaults=num_defaults,
        has_vararg=args.vararg is not None,
        kwonly=tuple(kwonly),
        kwonly_required=kwonly_required,
        has_kwarg=args.kwarg is not None,
    )


def _is_dataclass_field_optional(value_node: ast.expr | None) -> tuple[bool, bool]:
    """Return `(include_in_init, has_default)` for a dataclass annotated field."""
    if value_node is None:
        return True, False
    if isinstance(value_node, ast.Call) and _decorator_name(value_node.func) == "field":
        include = True
        has_default = False
        for kw in value_node.keywords:
            if kw.arg == "init" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                include = False
            if kw.arg in {"default", "default_factory"}:
                has_default = True
        return include, has_default
    return True, True


def _is_classvar_annotation(ann: ast.expr | None) -> bool:
    if ann is None:
        return False
    if isinstance(ann, ast.Name) and ann.id == "ClassVar":
        return True
    if isinstance(ann, ast.Attribute) and ann.attr == "ClassVar":
        return True
    if isinstance(ann, ast.Subscript):
        return _is_classvar_annotation(ann.value)
    return False


def _dataclass_kw_only(decorators: Sequence[ast.expr]) -> bool:
    for dec in decorators:
        if isinstance(dec, ast.Call) and _decorator_name(dec.func) == "dataclass":
            for kw in dec.keywords:
                if kw.arg == "kw_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    return True
    return False


def _extract_class_info(cls_node: ast.ClassDef) -> ClassInfo:
    dec_names = {_decorator_name(d) for d in cls_node.decorator_list}
    is_dc = "dataclass" in dec_names
    bases: list[str] = []
    for base in cls_node.bases:
        if isinstance(base, ast.Name):
            bases.append(base.id)
        elif isinstance(base, ast.Attribute):
            bases.append(base.attr)
        elif isinstance(base, ast.Subscript) and isinstance(base.value, ast.Name):
            bases.append(base.value.id)

    info = ClassInfo(name=cls_node.name, bases=bases, is_dataclass=is_dc)
    dc_fields: list[tuple[str, bool]] = []

    for stmt in cls_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mdecs = {_decorator_name(d) for d in stmt.decorator_list}
            if "overload" in mdecs:
                continue
            if stmt.name == "__getattr__":
                info.has_dynamic_getattr = True
            if "property" in mdecs:
                info.properties.add(stmt.name)
                info.attributes.add(stmt.name)
                continue
            is_static = "staticmethod" in mdecs
            is_cls = "classmethod" in mdecs
            if is_static:
                info.static_methods.add(stmt.name)
            if is_cls:
                info.class_methods.add(stmt.name)
            sig = _extract_function_sig(stmt, drop_first_arg=(not is_static))
            if stmt.name == "__init__":
                info.init_sig = sig
                # Collect self.attr assignments in __init__
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                                info.attributes.add(tgt.attr)
                    elif isinstance(sub, ast.AnnAssign):
                        if isinstance(sub.target, ast.Attribute) and isinstance(sub.target.value, ast.Name) and sub.target.value.id == "self":
                            info.attributes.add(sub.target.attr)
            else:
                if stmt.name in info.methods:
                    info.methods[stmt.name] = None
                else:
                    info.methods[stmt.name] = sig
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            info.attributes.add(stmt.target.id)
            if is_dc and not _is_classvar_annotation(stmt.annotation):
                include, has_default = _is_dataclass_field_optional(stmt.value)
                if include:
                    dc_fields.append((stmt.target.id, has_default))
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    info.attributes.add(tgt.id)

    if is_dc and info.init_sig is None and not bases:
        kw_only = _dataclass_kw_only(cls_node.decorator_list)
        if kw_only:
            kwonly_names = tuple(name for name, _ in dc_fields)
            kwonly_req = frozenset(name for name, has_def in dc_fields if not has_def)
            info.init_sig = FunctionSig(
                name="__init__",
                posonly=(),
                regular=(),
                num_defaults=0,
                has_vararg=False,
                kwonly=kwonly_names,
                kwonly_required=kwonly_req,
                has_kwarg=False,
            )
        else:
            reg_names = tuple(name for name, _ in dc_fields)
            num_defs = sum(1 for _, has_def in dc_fields if has_def)
            info.init_sig = FunctionSig(
                name="__init__",
                posonly=(),
                regular=reg_names,
                num_defaults=num_defs,
                has_vararg=False,
                kwonly=(),
                kwonly_required=frozenset(),
                has_kwarg=False,
            )

    return info


def _collect_target_names(target: ast.expr, out: set[str]) -> None:
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_target_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_target_names(target.value, out)


def _resolve_relative_module(current_mod: str, is_package: bool, level: int, module: str | None) -> str:
    if level == 0:
        return module or ""
    parts = current_mod.split(".")
    pkg_parts = parts if is_package else parts[:-1]
    if level > 1:
        drop = level - 1
        pkg_parts = pkg_parts[:-drop] if drop <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def _index_module_statements(
    stmts: Sequence[ast.stmt],
    info: ModuleInfo,
    in_conditional: bool = False,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = {_decorator_name(d) for d in stmt.decorator_list}
            if "overload" in decs:
                continue
            info.defined_symbols.add(stmt.name)
            if stmt.name == "__getattr__":
                info.has_dynamic_getattr = True
            sig = _extract_function_sig(stmt, drop_first_arg=False)
            if stmt.name in info.functions or in_conditional:
                info.functions[stmt.name] = None
            else:
                info.functions[stmt.name] = sig
        elif isinstance(stmt, ast.ClassDef):
            info.defined_symbols.add(stmt.name)
            cls_info = _extract_class_info(stmt)
            info.classes[stmt.name] = cls_info
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                _collect_target_names(tgt, info.defined_symbols)
        elif isinstance(stmt, ast.AnnAssign):
            _collect_target_names(stmt.target, info.defined_symbols)
        elif isinstance(stmt, ast.AugAssign):
            _collect_target_names(stmt.target, info.defined_symbols)
        elif hasattr(ast, "TypeAlias") and isinstance(stmt, ast.TypeAlias):
            if isinstance(stmt.name, ast.Name):
                info.defined_symbols.add(stmt.name.id)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                info.defined_symbols.add(local)
                info.mod_imports[local] = alias.name if alias.asname else alias.name.split(".", 1)[0]
                if "." in alias.name and not alias.asname:
                    info.mod_imports[alias.name] = alias.name
        elif isinstance(stmt, ast.ImportFrom):
            resolved_mod = _resolve_relative_module(
                info.module_name, info.is_package, stmt.level, stmt.module
            )
            for alias in stmt.names:
                if alias.name == "*":
                    info.has_star_import = True
                else:
                    local = alias.asname or alias.name
                    info.defined_symbols.add(local)
                    info.from_imports[local] = (resolved_mod, alias.name)
        elif isinstance(stmt, ast.If):
            _index_module_statements(stmt.body, info, in_conditional=True)
            _index_module_statements(stmt.orelse, info, in_conditional=True)
        elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            _index_module_statements(stmt.body, info, in_conditional=True)
            for handler in stmt.handlers:
                _index_module_statements(handler.body, info, in_conditional=True)
            _index_module_statements(stmt.orelse, info, in_conditional=True)
            _index_module_statements(stmt.finalbody, info, in_conditional=True)
        elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor)):
            _index_module_statements(stmt.body, info, in_conditional=True)


def _py_path_to_module(rel_path: str) -> tuple[str, bool] | None:
    if not rel_path.endswith(".py"):
        return None
    parts = rel_path.split("/")
    if parts[-1] == "__init__.py":
        mod_parts = parts[:-1]
        if not mod_parts:
            return None
        return ".".join(mod_parts), True
    stem = parts[-1][:-3]
    mod_parts = [*parts[:-1], stem]
    return ".".join(mod_parts), False


def _validate_call_against_sig(
    call: ast.Call,
    sig: FunctionSig,
    rel_path: str,
    callee_label: str,
) -> list[SemanticViolation]:
    violations: list[SemanticViolation] = []
    lineno = getattr(call, "lineno", 0)

    has_starred = any(isinstance(arg, ast.Starred) for arg in call.args)
    explicit_pos = sum(1 for arg in call.args if not isinstance(arg, ast.Starred))
    has_double_star = any(kw.arg is None for kw in call.keywords)
    explicit_kws = [kw.arg for kw in call.keywords if kw.arg is not None]
    explicit_kw_set = set(explicit_kws)

    all_pos = sig.posonly + sig.regular
    max_pos = len(all_pos)
    req_pos_count = max_pos - sig.num_defaults
    posonly_set = set(sig.posonly)
    allowed_kw_names = set(sig.regular) | set(sig.kwonly)

    if not sig.has_vararg and explicit_pos > max_pos:
        violations.append(
            SemanticViolation(
                code="AST_ARITY_TOO_MANY_POS",
                file_path=rel_path,
                line=lineno,
                message=(
                    f"Call to '{callee_label}' passes {explicit_pos} positional args, "
                    f"but signature accepts at most {max_pos}"
                ),
            )
        )

    bound_pos_names = set(all_pos[: min(explicit_pos, max_pos)])
    for kw_name in explicit_kws:
        if kw_name in posonly_set and not sig.has_kwarg:
            violations.append(
                SemanticViolation(
                    code="AST_POSONLY_AS_KEYWORD",
                    file_path=rel_path,
                    line=lineno,
                    message=(
                        f"Call to '{callee_label}' passes positional-only parameter "
                        f"'{kw_name}' as keyword argument"
                    ),
                )
            )
        elif kw_name in bound_pos_names and kw_name not in posonly_set:
            violations.append(
                SemanticViolation(
                    code="AST_MULTIPLE_VALUES_FOR_ARG",
                    file_path=rel_path,
                    line=lineno,
                    message=f"Call to '{callee_label}' supplies multiple values for argument '{kw_name}'",
                )
            )
        elif kw_name not in allowed_kw_names and not sig.has_kwarg:
            violations.append(
                SemanticViolation(
                    code="AST_UNEXPECTED_KEYWORD",
                    file_path=rel_path,
                    line=lineno,
                    message=f"Call to '{callee_label}' got an unexpected keyword argument '{kw_name}'",
                )
            )

    if not has_starred and not has_double_star:
        for idx, pname in enumerate(all_pos[:req_pos_count]):
            if idx < explicit_pos:
                continue
            if idx < len(sig.posonly) or pname not in explicit_kw_set:
                violations.append(
                    SemanticViolation(
                        code="AST_MISSING_REQUIRED_ARG",
                        file_path=rel_path,
                        line=lineno,
                        message=(
                            f"Call to '{callee_label}' missing required positional argument '{pname}'"
                        ),
                    )
                )
        for kname in sorted(sig.kwonly_required):
            if kname not in explicit_kw_set:
                violations.append(
                    SemanticViolation(
                        code="AST_MISSING_REQUIRED_KWONLY",
                        file_path=rel_path,
                        line=lineno,
                        message=(
                            f"Call to '{callee_label}' missing required keyword-only argument '{kname}'"
                        ),
                    )
                )

    return violations


def _is_import_error_handler(handlers: Sequence[ast.ExceptHandler]) -> bool:
    for h in handlers:
        if h.type is None:
            return True
        names: list[str] = []
        if isinstance(h.type, ast.Name):
            names.append(h.type.id)
        elif isinstance(h.type, ast.Tuple):
            for elt in h.type.elts:
                if isinstance(elt, ast.Name):
                    names.append(elt.id)
        if any(n in {"ImportError", "ModuleNotFoundError", "Exception"} for n in names):
            return True
    return False


def _is_pytest_raises_with(node: ast.With | ast.AsyncWith) -> bool:
    for item in node.items:
        ctx = item.context_expr
        if isinstance(ctx, ast.Call):
            fn = ctx.func
            if isinstance(fn, ast.Attribute) and fn.attr in {"raises", "assertRaises"}:
                return True
            if isinstance(fn, ast.Name) and fn.id in {"raises", "assertRaises"}:
                return True
    return False


def _extract_path_string_candidates(node: ast.AST) -> list[tuple[str, int, bool]]:
    """Extract `(literal_path, lineno, is_parent_relative)` from AST path expressions."""
    found: list[tuple[str, int, bool]] = []

    def _flatten_div_chain(expr: ast.expr) -> tuple[list[str], bool]:
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            left_parts, left_rel_parent = _flatten_div_chain(expr.left)
            if isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, str):
                return [*left_parts, expr.right.value], left_rel_parent
            return [], False
        if isinstance(expr, ast.Attribute) and expr.attr == "parent":
            return [], True
        if isinstance(expr, ast.Call):
            fn_name = _decorator_name(expr.func)
            if fn_name in {"Path", "PurePath", "PurePosixPath", "PureWindowsPath"}:
                if expr.args and isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
                    return [expr.args[0].value], False
                return [], False
        return [], False

    visited_divs: set[int] = set()

    def _walk(curr: ast.AST) -> None:
        if isinstance(curr, ast.BinOp) and isinstance(curr.op, ast.Div) and id(curr) not in visited_divs:
            # Mark inner BinOp nodes so we only evaluate the outermost `/` chain
            inner = curr
            while isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.Div):
                visited_divs.add(id(inner))
                inner = inner.left
            parts, rel_parent = _flatten_div_chain(curr)
            if parts:
                joined = "/".join(p.replace("\\", "/").strip("/") for p in parts if p)
                if joined:
                    found.append((joined, getattr(curr, "lineno", 0), rel_parent))
        elif isinstance(curr, ast.Call):
            fn_name = _decorator_name(curr.func)
            if fn_name in {"Path", "PurePath", "PurePosixPath", "open"}:
                if curr.args and isinstance(curr.args[0], ast.Constant) and isinstance(curr.args[0].value, str):
                    lit = curr.args[0].value.replace("\\", "/")
                    if lit and not lit.startswith(("/", "http://", "https://")):
                        found.append((lit.lstrip("./"), getattr(curr, "lineno", 0), False))
            elif fn_name == "join":
                str_args = [
                    a.value.replace("\\", "/").strip("/")
                    for a in curr.args
                    if isinstance(a, ast.Constant) and isinstance(a.value, str)
                ]
                if str_args:
                    found.append(("/".join(str_args), getattr(curr, "lineno", 0), True))
        for child in ast.iter_child_nodes(curr):
            _walk(child)

    _walk(node)
    return found


def verify_merged_tree_python_ast(
    py_sources: dict[str, str],
    all_tree_paths: Sequence[str],
    known_internal_roots: set[str],
) -> tuple[list[SemanticViolation], list[SemanticViolation]]:
    """Run pure in-memory Python 3.14 AST semantic verification on a merged Git tree.

    Returns `(semantic_violations, case_resource_violations)`.
    """
    semantic_violations: list[SemanticViolation] = []
    case_resource_violations: list[SemanticViolation] = []

    exact_tree_paths = set(all_tree_paths)
    casefolded_tree_map: dict[str, str] = {p.casefold(): p for p in all_tree_paths}

    modules: dict[str, ModuleInfo] = {}
    namespace_packages: set[str] = set()

    for rel_path in sorted(py_sources):
        mod_spec = _py_path_to_module(rel_path)
        if mod_spec is None:
            continue
        mod_name, is_pkg = mod_spec
        parts = mod_name.split(".")
        for depth in range(1, len(parts)):
            namespace_packages.add(".".join(parts[:depth]))
        known_internal_roots.add(parts[0])

        src = py_sources[rel_path]
        try:
            tree = ast.parse(src, filename=rel_path)
        except SyntaxError as exc:
            semantic_violations.append(
                SemanticViolation(
                    code="AST_SYNTAX_ERROR",
                    file_path=rel_path,
                    line=exc.lineno or 0,
                    message=f"SyntaxError: {exc.msg}",
                )
            )
            continue

        info = ModuleInfo(module_name=mod_name, rel_path=rel_path, is_package=is_pkg, tree=tree)
        _index_module_statements(tree.body, info)
        modules[mod_name] = info

    all_internal_mods = set(modules.keys()) | namespace_packages
    casefolded_internal_mods: dict[str, str] = {m.casefold(): m for m in all_internal_mods}
    known_internal_roots_folded = {r.casefold() for r in known_internal_roots}

    def _is_internal_module_ref(mod_name: str) -> bool:
        if not mod_name:
            return False
        root = mod_name.split(".", 1)[0]
        if root in known_internal_roots:
            return True
        if root.casefold() in known_internal_roots_folded and root not in STDLIB_NAMES:
            return True
        return False

    def _resolve_symbol_target(
        mod_name: str,
        sym_name: str,
        depth: int = 0,
    ) -> tuple[ModuleInfo | None, str]:
        if depth > 6:
            return None, sym_name
        minfo = modules.get(mod_name)
        if minfo is None:
            return None, sym_name
        if sym_name in minfo.functions or sym_name in minfo.classes:
            return minfo, sym_name
        if sym_name in minfo.from_imports:
            target_mod, target_sym = minfo.from_imports[sym_name]
            return _resolve_symbol_target(target_mod, target_sym, depth + 1)
        return minfo, sym_name

    def _resolve_callable_sig(mod_name: str, sym_name: str) -> FunctionSig | None:
        target_mod, target_sym = _resolve_symbol_target(mod_name, sym_name)
        if target_mod is None:
            return None
        if target_sym in target_mod.functions:
            return target_mod.functions[target_sym]
        if target_sym in target_mod.classes:
            return target_mod.classes[target_sym].init_sig
        return None

    def _resolve_class_info(mod_name: str, cls_name: str) -> ClassInfo | None:
        target_mod, target_sym = _resolve_symbol_target(mod_name, cls_name)
        if target_mod is None:
            return None
        return target_mod.classes.get(target_sym)

    for mod_name, minfo in sorted(modules.items()):
        rel_path = minfo.rel_path
        parent_dir = str(Path(rel_path).parent.as_posix())
        if parent_dir == ".":
            parent_dir = ""

        # 1. Resource path case-sensitivity audit
        for lit_path, lineno, rel_parent in _extract_path_string_candidates(minfo.tree):
            candidates: list[str] = []
            if rel_parent and parent_dir:
                candidates.append(f"{parent_dir}/{lit_path}")
            candidates.append(lit_path)
            if not rel_parent and parent_dir and "/" not in lit_path:
                candidates.append(f"{parent_dir}/{lit_path}")

            for cand in candidates:
                if cand in exact_tree_paths:
                    break
                folded_hit = casefolded_tree_map.get(cand.casefold())
                if folded_hit is not None and folded_hit != cand:
                    case_resource_violations.append(
                        SemanticViolation(
                            code="CONFLICT_CASE_SENSITIVE_RESOURCE",
                            file_path=rel_path,
                            line=lineno,
                            message=(
                                f"Case-sensitive resource path mismatch: code references '{cand}' "
                                f"but merged Git tree contains only '{folded_hit}'"
                            ),
                        )
                    )
                    break

        # 2. Import, symbol, attribute, and call-signature walker with lexical scope tracking
        def _audit_block(
            stmts: Sequence[ast.stmt],
            local_vars: set[str],
            var_class_types: dict[str, ClassInfo],
            skip_import_checks: bool = False,
            skip_call_checks: bool = False,
            current_class: ClassInfo | None = None,
        ) -> None:
            for stmt in stmts:
                if isinstance(stmt, ast.Import):
                    if not skip_import_checks:
                        for alias in stmt.names:
                            if _is_internal_module_ref(alias.name):
                                if alias.name not in all_internal_mods:
                                    folded = casefolded_internal_mods.get(alias.name.casefold())
                                    code = "AST_CASE_MISMATCH_MODULE" if folded else "AST_MISSING_MODULE"
                                    extra = f" (tree has '{folded}')" if folded else ""
                                    semantic_violations.append(
                                        SemanticViolation(
                                            code=code,
                                            file_path=rel_path,
                                            line=stmt.lineno,
                                            message=f"Cannot resolve internal module '{alias.name}'{extra}",
                                        )
                                    )
                    continue

                if isinstance(stmt, ast.ImportFrom):
                    resolved_mod = _resolve_relative_module(
                        minfo.module_name, minfo.is_package, stmt.level, stmt.module
                    )
                    if not skip_import_checks and (stmt.level > 0 or _is_internal_module_ref(resolved_mod)):
                        if resolved_mod not in all_internal_mods:
                            folded = casefolded_internal_mods.get(resolved_mod.casefold())
                            code = "AST_CASE_MISMATCH_MODULE" if folded else "AST_MISSING_MODULE"
                            extra = f" (tree has '{folded}')" if folded else ""
                            semantic_violations.append(
                                SemanticViolation(
                                    code=code,
                                    file_path=rel_path,
                                    line=stmt.lineno,
                                    message=f"Cannot resolve internal module '{resolved_mod}'{extra}",
                                )
                            )
                        else:
                            target_info = modules.get(resolved_mod)
                            for alias in stmt.names:
                                if alias.name == "*":
                                    continue
                                submod = f"{resolved_mod}.{alias.name}"
                                if submod in all_internal_mods:
                                    continue
                                if target_info is not None:
                                    if (
                                        alias.name not in target_info.defined_symbols
                                        and not target_info.has_star_import
                                        and not target_info.has_dynamic_getattr
                                    ):
                                        semantic_violations.append(
                                            SemanticViolation(
                                                code="AST_MISSING_SYMBOL",
                                                file_path=rel_path,
                                                line=stmt.lineno,
                                                message=(
                                                    f"Cannot import name '{alias.name}' from "
                                                    f"'{resolved_mod}'"
                                                ),
                                            )
                                        )
                    continue

                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_locals = set(local_vars)
                    fn_types = dict(var_class_types)
                    all_fn_args = [
                        *stmt.args.posonlyargs,
                        *stmt.args.args,
                        *stmt.args.kwonlyargs,
                    ]
                    if stmt.args.vararg:
                        all_fn_args.append(stmt.args.vararg)
                    if stmt.args.kwarg:
                        all_fn_args.append(stmt.args.kwarg)
                    for arg_node in all_fn_args:
                        fn_locals.add(arg_node.arg)
                        if isinstance(arg_node.annotation, ast.Name):
                            cinfo = _resolve_class_info(mod_name, arg_node.annotation.id)
                            if cinfo is not None:
                                fn_types[arg_node.arg] = cinfo
                    # Audit defaults & decorators in outer scope
                    for expr in [*stmt.decorator_list, *stmt.args.defaults]:
                        _audit_expr(expr, local_vars, var_class_types, skip_call_checks, current_class)
                    for expr in stmt.args.kw_defaults:
                        if expr is not None:
                            _audit_expr(expr, local_vars, var_class_types, skip_call_checks, current_class)
                    _audit_block(
                        stmt.body,
                        fn_locals,
                        fn_types,
                        skip_import_checks=skip_import_checks,
                        skip_call_checks=skip_call_checks,
                        current_class=current_class,
                    )
                    continue

                if isinstance(stmt, ast.ClassDef):
                    cls_info = minfo.classes.get(stmt.name)
                    for dec in stmt.decorator_list:
                        _audit_expr(dec, local_vars, var_class_types, skip_call_checks, current_class)
                    _audit_block(
                        stmt.body,
                        set(local_vars),
                        dict(var_class_types),
                        skip_import_checks=skip_import_checks,
                        skip_call_checks=skip_call_checks,
                        current_class=cls_info,
                    )
                    continue

                if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                    optional_import_try = _is_import_error_handler(stmt.handlers)
                    _audit_block(
                        stmt.body,
                        local_vars,
                        var_class_types,
                        skip_import_checks=(skip_import_checks or optional_import_try),
                        skip_call_checks=skip_call_checks,
                        current_class=current_class,
                    )
                    for handler in stmt.handlers:
                        h_locals = set(local_vars)
                        if handler.name:
                            h_locals.add(handler.name)
                        _audit_block(
                            handler.body,
                            h_locals,
                            dict(var_class_types),
                            skip_import_checks=skip_import_checks,
                            skip_call_checks=skip_call_checks,
                            current_class=current_class,
                        )
                    _audit_block(stmt.orelse, local_vars, var_class_types, skip_import_checks, skip_call_checks, current_class)
                    _audit_block(stmt.finalbody, local_vars, var_class_types, skip_import_checks, skip_call_checks, current_class)
                    continue

                if isinstance(stmt, (ast.With, ast.AsyncWith)):
                    raises_block = _is_pytest_raises_with(stmt)
                    for item in stmt.items:
                        _audit_expr(item.context_expr, local_vars, var_class_types, skip_call_checks, current_class)
                        if item.optional_vars is not None:
                            _collect_target_names(item.optional_vars, local_vars)
                    _audit_block(
                        stmt.body,
                        local_vars,
                        var_class_types,
                        skip_import_checks=skip_import_checks,
                        skip_call_checks=(skip_call_checks or raises_block),
                        current_class=current_class,
                    )
                    continue

                if isinstance(stmt, ast.If):
                    _audit_expr(stmt.test, local_vars, var_class_types, skip_call_checks, current_class)
                    _audit_block(stmt.body, set(local_vars), dict(var_class_types), skip_import_checks, skip_call_checks, current_class)
                    _audit_block(stmt.orelse, set(local_vars), dict(var_class_types), skip_import_checks, skip_call_checks, current_class)
                    continue

                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    _audit_expr(stmt.iter, local_vars, var_class_types, skip_call_checks, current_class)
                    loop_locals = set(local_vars)
                    _collect_target_names(stmt.target, loop_locals)
                    _audit_block(stmt.body, loop_locals, dict(var_class_types), skip_import_checks, skip_call_checks, current_class)
                    _audit_block(stmt.orelse, local_vars, var_class_types, skip_import_checks, skip_call_checks, current_class)
                    continue

                if isinstance(stmt, ast.While):
                    _audit_expr(stmt.test, local_vars, var_class_types, skip_call_checks, current_class)
                    _audit_block(stmt.body, set(local_vars), dict(var_class_types), skip_import_checks, skip_call_checks, current_class)
                    _audit_block(stmt.orelse, local_vars, var_class_types, skip_import_checks, skip_call_checks, current_class)
                    continue

                if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                    _audit_expr(stmt.subject, local_vars, var_class_types, skip_call_checks, current_class)
                    for case in stmt.cases:
                        if case.guard is not None:
                            _audit_expr(case.guard, local_vars, var_class_types, skip_call_checks, current_class)
                        _audit_block(case.body, set(local_vars), dict(var_class_types), skip_import_checks, skip_call_checks, current_class)
                    continue

                # Assignments track local shadowing and class instantiations
                if isinstance(stmt, ast.Assign):
                    _audit_expr(stmt.value, local_vars, var_class_types, skip_call_checks, current_class)
                    inst_cls: ClassInfo | None = None
                    if isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name):
                        inst_cls = _resolve_class_info(mod_name, stmt.value.func.id)
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            local_vars.add(tgt.id)
                            if inst_cls is not None:
                                var_class_types[tgt.id] = inst_cls
                            else:
                                var_class_types.pop(tgt.id, None)
                        else:
                            _collect_target_names(tgt, local_vars)
                    continue

                if isinstance(stmt, ast.AnnAssign):
                    if stmt.value is not None:
                        _audit_expr(stmt.value, local_vars, var_class_types, skip_call_checks, current_class)
                    if isinstance(stmt.target, ast.Name):
                        local_vars.add(stmt.target.id)
                        if isinstance(stmt.annotation, ast.Name):
                            cinfo = _resolve_class_info(mod_name, stmt.annotation.id)
                            if cinfo is not None:
                                var_class_types[stmt.target.id] = cinfo
                    continue

                # Any other statement (Return, Expr, Assert, Raise, etc.)
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.expr):
                        _audit_expr(child, local_vars, var_class_types, skip_call_checks, current_class)

        def _resolve_owner_module(owner_expr: ast.expr, local_vars: set[str]) -> str | None:
            parts: list[str] = []
            curr = owner_expr
            while isinstance(curr, ast.Attribute):
                parts.append(curr.attr)
                curr = curr.value
            if not isinstance(curr, ast.Name):
                return None
            parts.append(curr.id)
            parts.reverse()
            head = parts[0]
            if head in local_vars:
                return None
            if len(parts) == 1:
                if head in minfo.mod_imports:
                    return minfo.mod_imports[head]
                if head in minfo.from_imports:
                    fm, fs = minfo.from_imports[head]
                    cand = f"{fm}.{fs}" if fm else fs
                    if cand in modules:
                        return cand
                return None
            # Dotted chain e.g. `src.billing`
            if head in minfo.mod_imports:
                base_mod = minfo.mod_imports[head]
                full_cand = ".".join([base_mod, *parts[1:]]) if base_mod != head else ".".join(parts)
                if full_cand in modules:
                    return full_cand
            joined = ".".join(parts)
            if joined in modules:
                return joined
            return None

        def _audit_expr(
            expr: ast.expr,
            local_vars: set[str],
            var_class_types: dict[str, ClassInfo],
            skip_call_checks: bool,
            current_class: ClassInfo | None,
        ) -> None:
            if isinstance(expr, ast.Call):
                if not skip_call_checks:
                    _check_call_node(expr, local_vars, var_class_types, current_class)
                for a in expr.args:
                    _audit_expr(a, local_vars, var_class_types, skip_call_checks, current_class)
                for kw in expr.keywords:
                    _audit_expr(kw.value, local_vars, var_class_types, skip_call_checks, current_class)
                # Also walk non-trivial func expressions (e.g. chained calls)
                if not isinstance(expr.func, (ast.Name, ast.Attribute)):
                    _audit_expr(expr.func, local_vars, var_class_types, skip_call_checks, current_class)
                elif isinstance(expr.func, ast.Attribute) and not isinstance(expr.func.value, ast.Name):
                    if _resolve_owner_module(expr.func.value, local_vars) is None:
                        _audit_expr(expr.func.value, local_vars, var_class_types, skip_call_checks, current_class)
                return

            if isinstance(expr, ast.Attribute):
                target_mod_name = _resolve_owner_module(expr.value, local_vars)
                if target_mod_name is not None:
                    tmod = modules.get(target_mod_name)
                    attr = expr.attr
                    if (
                        tmod is not None
                        and not attr.startswith("__")
                        and attr not in tmod.defined_symbols
                        and f"{target_mod_name}.{attr}" not in all_internal_mods
                        and not tmod.has_star_import
                        and not tmod.has_dynamic_getattr
                    ):
                        semantic_violations.append(
                            SemanticViolation(
                                code="AST_MISSING_SYMBOL",
                                file_path=rel_path,
                                line=expr.lineno,
                                message=f"Module '{target_mod_name}' has no attribute '{attr}'",
                            )
                        )
                    return

            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    _audit_expr(child, local_vars, var_class_types, skip_call_checks, current_class)

        def _check_call_node(
            call: ast.Call,
            local_vars: set[str],
            var_class_types: dict[str, ClassInfo],
            current_class: ClassInfo | None,
        ) -> None:
            # 1. Direct name call: foo(...) or MyClass(...)
            if isinstance(call.func, ast.Name):
                fn_name = call.func.id
                if fn_name in local_vars:
                    return
                sig = _resolve_callable_sig(mod_name, fn_name)
                if sig is not None:
                    semantic_violations.extend(_validate_call_against_sig(call, sig, rel_path, fn_name))
                return

            # 2. Attribute call: alias.fn(...), src.billing.fn(...), obj.method(...), self.method(...)
            if isinstance(call.func, ast.Attribute):
                attr = call.func.attr
                target_mod_name = _resolve_owner_module(call.func.value, local_vars)
                if target_mod_name is not None:
                    tmod = modules.get(target_mod_name)
                    if tmod is not None:
                        if (
                            not attr.startswith("__")
                            and attr not in tmod.defined_symbols
                            and f"{target_mod_name}.{attr}" not in all_internal_mods
                            and not tmod.has_star_import
                            and not tmod.has_dynamic_getattr
                        ):
                            semantic_violations.append(
                                SemanticViolation(
                                    code="AST_MISSING_SYMBOL",
                                    file_path=rel_path,
                                    line=call.lineno,
                                    message=f"Module '{target_mod_name}' has no attribute '{attr}'",
                                )
                            )
                            return
                        sig = _resolve_callable_sig(target_mod_name, attr)
                        if sig is not None:
                            semantic_violations.extend(
                                _validate_call_against_sig(call, sig, rel_path, f"{target_mod_name}.{attr}")
                            )
                    return

                if isinstance(call.func.value, ast.Name):
                    owner = call.func.value.id

                    # self.method(...) inside class
                    if owner == "self" and current_class is not None:
                        if attr in current_class.methods:
                            msig = current_class.methods[attr]
                            if msig is not None:
                                semantic_violations.extend(
                                    _validate_call_against_sig(call, msig, rel_path, f"{current_class.name}.{attr}")
                                )
                        elif (
                            not current_class.bases
                            and not current_class.has_dynamic_getattr
                            and attr not in current_class.attributes
                            and attr not in current_class.properties
                            and not attr.startswith("__")
                        ):
                            semantic_violations.append(
                                SemanticViolation(
                                    code="AST_MISSING_METHOD",
                                    file_path=rel_path,
                                    line=call.lineno,
                                    message=f"Class '{current_class.name}' has no method '{attr}'",
                                )
                            )
                        return

                    # Typed or instantiated local variable: svc.method(...)
                    if owner in var_class_types:
                        cinfo = var_class_types[owner]
                        if attr in cinfo.methods:
                            msig = cinfo.methods[attr]
                            if msig is not None:
                                semantic_violations.extend(
                                    _validate_call_against_sig(call, msig, rel_path, f"{cinfo.name}.{attr}")
                                )
                        elif (
                            not cinfo.bases
                            and not cinfo.has_dynamic_getattr
                            and attr not in cinfo.attributes
                            and attr not in cinfo.properties
                            and not attr.startswith("__")
                        ):
                            semantic_violations.append(
                                SemanticViolation(
                                    code="AST_MISSING_METHOD",
                                    file_path=rel_path,
                                    line=call.lineno,
                                    message=f"Class '{cinfo.name}' has no method '{attr}'",
                                )
                            )
                        return

                    if owner in local_vars:
                        return

                    # Class static/classmethod call: MyClass.from_dict(...)
                    cinfo = _resolve_class_info(mod_name, owner)
                    if cinfo is not None and attr in cinfo.methods:
                        if attr in cinfo.static_methods or attr in cinfo.class_methods:
                            msig = cinfo.methods[attr]
                            if msig is not None:
                                semantic_violations.extend(
                                    _validate_call_against_sig(call, msig, rel_path, f"{cinfo.name}.{attr}")
                                )

        _audit_block(minfo.tree.body, set(), {})

    return semantic_violations, case_resource_violations


# ============================================================================
# Speculative Semantic Merge Queue with Binary Bisection
# ============================================================================


@dataclass(slots=True)
class _EvalResult:
    ok: bool
    status: str
    exit_code: int
    merged_tree_sha: str | None = None
    ephemeral_commit_sha: str | None = None
    conflict_details: str = ""
    case_collisions: list[tuple[str, str]] = field(default_factory=list)
    win32_hazards: list[str] = field(default_factory=list)
    orphan_submodules: list[str] = field(default_factory=list)
    semantic_violations: list[dict[str, Any]] = field(default_factory=list)
    suite_returncode: int | None = None
    suite_stdout: str = ""
    suite_stderr: str = ""
    timings: StageTiming = field(default_factory=StageTiming)
    culprit_index: int | None = None


class SmardSemanticMergeQueue:
    """Speculative anti-skew merge queue backed by `git merge-tree --write-tree --messages`,
    binary bisection, pure-memory NTFS/Win32/submodule/AST verification, and lossless `--no-ff` promotion.
    """

    def __init__(
        self,
        repo_dir: Path,
        target_branch: str = "main",
        verify_commands: Sequence[Sequence[str]] | None = None,
        scratch_root: Path | None = None,
        enforce_case_insensitive_fs: bool = True,
        enforce_win32_paths: bool = True,
        enforce_submodule_integrity: bool = True,
        enforce_ast_semantics: bool = True,
        lock_timeout_s: float = 15.0,
    ) -> None:
        self.repo_dir = repo_dir.resolve()
        self.target_branch = target_branch
        self._using_default_verify = verify_commands is None
        if verify_commands is None:
            py_exe = str(Path(sys.executable).resolve())
            self.verify_commands: list[list[str]] = [
                [py_exe, "-m", "compileall", "-q", "."],
                [py_exe, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
            ]
        else:
            self.verify_commands = [list(cmd) for cmd in verify_commands]
        self.enforce_case_insensitive_fs = enforce_case_insensitive_fs
        self.enforce_win32_paths = enforce_win32_paths
        self.enforce_submodule_integrity = enforce_submodule_integrity
        self.enforce_ast_semantics = enforce_ast_semantics
        self.lock_timeout_s = lock_timeout_s

        git_common_proc = _run_cmd(["git", "rev-parse", "--git-common-dir"], cwd=self.repo_dir)
        if git_common_proc.returncode != 0:
            raise RuntimeError(f"Not a valid Git repository ({self.repo_dir.name}): {git_common_proc.stderr.strip()}")
        raw_common = Path(git_common_proc.stdout.strip())
        self.git_common_dir = raw_common if raw_common.is_absolute() else (self.repo_dir / raw_common).resolve()
        self.lock_path = self.git_common_dir / "merge-gate.queue.lock"
        self.scratch_root = (
            scratch_root.resolve()
            if scratch_root is not None
            else (self.git_common_dir / "merge-gate-ephemeral")
        )

    def _git(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return _run_cmd(["git", "--no-pager", *args], cwd=cwd or self.repo_dir)

    def _rev_parse(self, rev: str) -> str:
        proc = self._git("rev-parse", "--verify", f"{rev}^{{commit}}")
        if proc.returncode != 0:
            raise ValueError(f"Cannot resolve commit '{rev}': {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _status_porcelain(self, cwd: Path | None = None) -> str:
        proc = self._git("status", "--porcelain", cwd=cwd)
        return proc.stdout

    def _list_tree_entries(self, tree_or_commit: str) -> list[TreeEntry]:
        proc = _run_cmd_bytes(
            ["git", "--no-pager", "ls-tree", "-r", "-z", tree_or_commit],
            cwd=self.repo_dir,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git ls-tree failed for {tree_or_commit}: {proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        entries: list[TreeEntry] = []
        for raw_rec in proc.stdout.split(b"\x00"):
            if not raw_rec:
                continue
            tab_idx = raw_rec.find(b"\t")
            if tab_idx < 0:
                continue
            meta = raw_rec[:tab_idx].decode("ascii", errors="replace").split()
            path = raw_rec[tab_idx + 1 :].decode("utf-8", errors="surrogateescape")
            if len(meta) == 3:
                entries.append(TreeEntry(mode=meta[0], obj_type=meta[1], obj_sha=meta[2], path=path))
        return entries

    def _read_blobs_batch(self, shas: Sequence[str]) -> dict[str, bytes]:
        """Read multiple Git blobs in a single `git cat-file --batch` invocation."""
        unique_shas = list(dict.fromkeys(shas))
        if not unique_shas:
            return {}
        payload = ("\n".join(unique_shas) + "\n").encode("ascii")
        proc = _run_cmd_bytes(["git", "--no-pager", "cat-file", "--batch"], cwd=self.repo_dir, input_bytes=payload)
        if proc.returncode != 0:
            raise RuntimeError(
                f"git cat-file --batch failed: {proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        out: dict[str, bytes] = {}
        buf = proc.stdout
        pos = 0
        total = len(buf)
        for _ in unique_shas:
            if pos >= total:
                break
            nl = buf.find(b"\n", pos)
            if nl < 0:
                break
            header = buf[pos:nl].decode("ascii", errors="replace").strip()
            pos = nl + 1
            parts = header.split()
            if len(parts) >= 3 and parts[1] != "missing":
                sha = parts[0]
                size = int(parts[2])
                out[sha] = buf[pos : pos + size]
                pos += size + 1  # skip trailing newline
        return out

    def _has_python_tests(self, paths: Sequence[str]) -> bool:
        for p in paths:
            name = p.rsplit("/", 1)[-1]
            if name.endswith(".py") and (
                name.startswith("test_") or name.endswith("_test.py") or p.startswith("tests/")
            ):
                return True
        return False

    def _collect_known_roots(self, base_sha: str, pr_shas: Sequence[str]) -> set[str]:
        roots: set[str] = set()
        for rev in (base_sha, *pr_shas):
            for entry in self._list_tree_entries(rev):
                if entry.path.endswith(".py"):
                    mod = _py_path_to_module(entry.path)
                    if mod is not None:
                        roots.add(mod[0].split(".", 1)[0])
        return roots

    def _speculative_eval(
        self,
        base_commit_sha: str,
        pr_items: Sequence[tuple[str, str]],
        known_internal_roots: set[str],
        base_has_tests: bool,
    ) -> _EvalResult:
        """Speculatively merge `pr_items` in order onto `base_commit_sha` purely in memory
        via `git merge-tree --write-tree --messages`, run NTFS/Win32/submodule/AST audits,
        and (if configured) run verification commands in an ephemeral detached worktree.
        """
        t_start = time.perf_counter()
        timings = StageTiming()

        # Phase 1: Pure in-memory speculative chain via `git merge-tree --write-tree --messages`
        t_mt = time.perf_counter()
        curr_commit = base_commit_sha
        merged_tree_sha: str | None = None

        for idx, (pr_ref, pr_tip_sha) in enumerate(pr_items):
            mt_proc = self._git("merge-tree", "--write-tree", "--messages", curr_commit, pr_tip_sha)
            if mt_proc.returncode != 0:
                timings.merge_tree_ms = round((time.perf_counter() - t_mt) * 1000.0, 3)
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                details = "\n".join(part for part in (mt_proc.stdout.strip(), mt_proc.stderr.strip()) if part)
                return _EvalResult(
                    ok=False,
                    status="CONFLICT_STRUCTURAL",
                    exit_code=EXIT_STRUCTURAL_CONFLICT,
                    conflict_details=details,
                    timings=timings,
                    culprit_index=idx,
                )
            lines = mt_proc.stdout.splitlines()
            merged_tree_sha = lines[0].strip() if lines else ""
            if len(merged_tree_sha) != 40:
                timings.merge_tree_ms = round((time.perf_counter() - t_mt) * 1000.0, 3)
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return _EvalResult(
                    ok=False,
                    status="CONFLICT_STRUCTURAL",
                    exit_code=EXIT_STRUCTURAL_CONFLICT,
                    conflict_details=f"Unexpected merge-tree output: {mt_proc.stdout.strip()}",
                    timings=timings,
                    culprit_index=idx,
                )
            ct_proc = self._git(
                "commit-tree",
                merged_tree_sha,
                "-p",
                curr_commit,
                "-p",
                pr_tip_sha,
                "-m",
                f"speculative merge {pr_ref} ({pr_tip_sha[:12]})",
            )
            if ct_proc.returncode != 0:
                timings.merge_tree_ms = round((time.perf_counter() - t_mt) * 1000.0, 3)
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return _EvalResult(
                    ok=False,
                    status="MATERIALIZE_ERROR",
                    exit_code=EXIT_MATERIALIZE_ERROR,
                    conflict_details=f"git commit-tree failed: {ct_proc.stderr.strip()}",
                    timings=timings,
                    culprit_index=idx,
                )
            curr_commit = ct_proc.stdout.strip()

        timings.merge_tree_ms = round((time.perf_counter() - t_mt) * 1000.0, 3)
        assert merged_tree_sha is not None

        # Phase 2: Pure in-memory NTFS / Win32 / Submodule audit (`git ls-tree -r -z`)
        t_audit = time.perf_counter()
        entries = self._list_tree_entries(merged_tree_sha)
        tree_paths = [e.path for e in entries]

        win32_hazards: list[str] = []
        if self.enforce_win32_paths:
            win32_hazards = detect_win32_path_hazards(tree_paths)

        case_collisions: list[tuple[str, str]] = []
        if self.enforce_case_insensitive_fs:
            case_collisions = detect_case_folding_collisions(tree_paths)

        orphan_submodules: list[str] = []
        if self.enforce_submodule_integrity:
            has_gitlinks = any(e.mode == "160000" for e in entries)
            if has_gitlinks:
                gm_entry = next((e for e in entries if e.path == ".gitmodules" and e.obj_type == "blob"), None)
                gm_text: str | None = None
                if gm_entry is not None:
                    blobs = self._read_blobs_batch([gm_entry.obj_sha])
                    raw_gm = blobs.get(gm_entry.obj_sha)
                    if raw_gm is not None:
                        gm_text = raw_gm.decode("utf-8-sig", errors="replace")
                orphan_submodules = detect_orphan_submodules(entries, gm_text)

        timings.tree_audit_ms = round((time.perf_counter() - t_audit) * 1000.0, 3)

        if win32_hazards:
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return _EvalResult(
                ok=False,
                status="CONFLICT_WIN32_PATH",
                exit_code=EXIT_WIN32_PATH_HAZARD,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                conflict_details=f"Win32/NTFS path hazard detected: {', '.join(win32_hazards)}",
                win32_hazards=win32_hazards,
                case_collisions=case_collisions,
                timings=timings,
            )

        if case_collisions:
            formatted = ", ".join(f"{a} <-> {b}" for a, b in case_collisions)
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return _EvalResult(
                ok=False,
                status="CONFLICT_NTFS_CASE",
                exit_code=EXIT_NTFS_CASE_CONFLICT,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                conflict_details=f"Case-insensitive filesystem path collision detected: {formatted}",
                case_collisions=case_collisions,
                timings=timings,
            )

        if orphan_submodules:
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return _EvalResult(
                ok=False,
                status="CONFLICT_ORPHAN_SUBMODULE",
                exit_code=EXIT_ORPHAN_SUBMODULE,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                conflict_details=f"Orphan or invalid submodule gitlink detected: {', '.join(orphan_submodules)}",
                orphan_submodules=orphan_submodules,
                timings=timings,
            )

        # Phase 3: Pure in-memory Python 3.14 static AST semantic & resource-case verification
        t_ast = time.perf_counter()
        if self.enforce_ast_semantics:
            py_entries = [e for e in entries if e.obj_type == "blob" and e.path.endswith(".py")]
            blobs = self._read_blobs_batch([e.obj_sha for e in py_entries])
            py_sources: dict[str, str] = {}
            for entry in py_entries:
                raw = blobs.get(entry.obj_sha, b"")
                py_sources[entry.path] = raw.decode("utf-8-sig", errors="replace")
            sem_viols, res_viols = verify_merged_tree_python_ast(
                py_sources=py_sources,
                all_tree_paths=tree_paths,
                known_internal_roots=set(known_internal_roots),
            )
            timings.ast_check_ms = round((time.perf_counter() - t_ast) * 1000.0, 3)

            if res_viols:
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return _EvalResult(
                    ok=False,
                    status="CONFLICT_CASE_SENSITIVE_RESOURCE",
                    exit_code=EXIT_CASE_RESOURCE_SKEW,
                    merged_tree_sha=merged_tree_sha,
                    ephemeral_commit_sha=curr_commit,
                    conflict_details="; ".join(v.message for v in res_viols),
                    semantic_violations=[v.to_dict() for v in res_viols],
                    timings=timings,
                )

            if sem_viols:
                timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
                return _EvalResult(
                    ok=False,
                    status="SEMANTIC_AST_SKEW",
                    exit_code=EXIT_SEMANTIC_AST_SKEW,
                    merged_tree_sha=merged_tree_sha,
                    ephemeral_commit_sha=curr_commit,
                    conflict_details="; ".join(f"[{v.code}] {v.file_path}:{v.line} {v.message}" for v in sem_viols),
                    semantic_violations=[v.to_dict() for v in sem_viols],
                    timings=timings,
                )
        else:
            timings.ast_check_ms = round((time.perf_counter() - t_ast) * 1000.0, 3)

        # Phase 4: Optional runtime verification commands in isolated ephemeral detached worktree
        if not self.verify_commands:
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return _EvalResult(
                ok=True,
                status="VERIFIED",
                exit_code=EXIT_PROMOTED,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                suite_returncode=0,
                timings=timings,
            )

        t_wt = time.perf_counter()
        self.scratch_root.mkdir(parents=True, exist_ok=True)
        ephemeral_wt = self.scratch_root / f"wt-{uuid.uuid4().hex[:12]}"
        wt_add_proc = self._git("worktree", "add", "--detach", str(ephemeral_wt), curr_commit)
        timings.worktree_materialize_ms = round((time.perf_counter() - t_wt) * 1000.0, 3)
        if wt_add_proc.returncode != 0:
            _rmtree_ntfs_safe(ephemeral_wt)
            self._git("worktree", "prune")
            timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            return _EvalResult(
                ok=False,
                status="MATERIALIZE_ERROR",
                exit_code=EXIT_MATERIALIZE_ERROR,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                conflict_details=f"git worktree add failed: {wt_add_proc.stderr.strip()}",
                timings=timings,
            )

        suite_rc = 0
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        merged_has_tests = self._has_python_tests(tree_paths)
        docs_only_no_tests = (not base_has_tests) and (not merged_has_tests)

        try:
            t_suite = time.perf_counter()
            for cmd in self.verify_commands:
                run_proc = _run_cmd(cmd, cwd=ephemeral_wt)
                if run_proc.stdout:
                    stdout_chunks.append(run_proc.stdout)
                if run_proc.stderr:
                    stderr_chunks.append(run_proc.stderr)
                is_pytest_cmd = any("pytest" in part.lower() for part in cmd)
                if run_proc.returncode == 5 and self._using_default_verify and is_pytest_cmd and docs_only_no_tests:
                    # FP #1 closure: legitimate docs-only repo with zero tests
                    continue
                if run_proc.returncode != 0:
                    suite_rc = run_proc.returncode
                    break
            timings.verification_suite_ms = round((time.perf_counter() - t_suite) * 1000.0, 3)
        finally:
            t_clean = time.perf_counter()
            self._git("worktree", "remove", "--force", str(ephemeral_wt))
            _rmtree_ntfs_safe(ephemeral_wt)
            self._git("worktree", "prune")
            timings.cleanup_ms = round((time.perf_counter() - t_clean) * 1000.0, 3)

        combined_stdout = "\n".join(stdout_chunks).strip()
        combined_stderr = "\n".join(stderr_chunks).strip()
        timings.total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

        if suite_rc != 0:
            return _EvalResult(
                ok=False,
                status="FAILED_VERIFICATION",
                exit_code=EXIT_VERIFICATION_FAILED,
                merged_tree_sha=merged_tree_sha,
                ephemeral_commit_sha=curr_commit,
                suite_returncode=suite_rc,
                suite_stdout=combined_stdout,
                suite_stderr=combined_stderr,
                timings=timings,
            )

        return _EvalResult(
            ok=True,
            status="VERIFIED",
            exit_code=EXIT_PROMOTED,
            merged_tree_sha=merged_tree_sha,
            ephemeral_commit_sha=curr_commit,
            suite_returncode=0,
            suite_stdout=combined_stdout,
            suite_stderr=combined_stderr,
            timings=timings,
        )

    def _primary_dirty_paths(self) -> tuple[set[str], set[str]]:
        """Return `(staged_paths, unstaged_tracked_paths)` in the primary worktree."""
        proc = _run_cmd_bytes(["git", "--no-pager", "status", "--porcelain", "-z"], cwd=self.repo_dir)
        staged: set[str] = set()
        unstaged: set[str] = set()
        tokens = proc.stdout.split(b"\x00")
        idx = 0
        while idx < len(tokens):
            rec = tokens[idx]
            idx += 1
            if len(rec) < 4:
                continue
            xy = rec[:2].decode("ascii", errors="replace")
            path = rec[3:].decode("utf-8", errors="surrogateescape")
            if xy == "??":
                continue
            if xy[0] != " ":
                staged.add(path)
            if xy[1] != " ":
                unstaged.add(path)
            if xy[0] in {"R", "C"} and idx < len(tokens):
                # Consume second path of rename/copy entry
                old_p = tokens[idx].decode("utf-8", errors="surrogateescape")
                idx += 1
                staged.add(old_p)
        return staged, unstaged

    def _promote_verified_commit(
        self,
        old_main_sha: str,
        new_main_sha: str,
        pr_ref: str,
        pr_tip_sha: str,
    ) -> tuple[bool, str]:
        """Promote verified commit `new_main_sha` onto `refs/heads/<target_branch>` preserving
        exact `--no-ff` topology, original PR commit SHAs, SSH signatures, and any unrelated
        staged/local files in the primary worktree.
        """
        head_sym = self._git("symbolic-ref", "-q", "HEAD")
        expected_ref = f"refs/heads/{self.target_branch}"
        on_target_branch = head_sym.returncode == 0 and head_sym.stdout.strip() == expected_ref

        if not on_target_branch:
            upd = self._git("update-ref", expected_ref, new_main_sha, old_main_sha)
            if upd.returncode != 0:
                return False, f"git update-ref failed: {upd.stderr.strip()}"
            return True, ""

        staged_paths, unstaged_paths = self._primary_dirty_paths()
        dirty_tracked = staged_paths | unstaged_paths

        if not dirty_tracked:
            parents = self._git("rev-list", "--parents", "-n", "1", new_main_sha).stdout.split()
            is_direct_single_pr = (
                len(parents) == 3 and parents[1] == old_main_sha and parents[2] == pr_tip_sha
            )
            if is_direct_single_pr:
                merge_msg = f"Merge {pr_ref} ({pr_tip_sha[:12]}) via smard_semantic_merge_queue"
                merge_proc = self._git("merge", "--no-ff", "--no-gpg-sign", "-m", merge_msg, pr_tip_sha)
                if merge_proc.returncode == 0:
                    return True, ""
                self._git("merge", "--abort")

        # Disjoint primary-index promotion (FP #3 closure) OR multi-PR batch promotion:
        diff_proc = self._git("diff", "--name-status", "--no-renames", old_main_sha, new_main_sha)
        added_or_modified: list[str] = []
        deleted: list[str] = []
        all_changed: set[str] = set()
        for line in diff_proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            status_code, rel_p = parts[0], parts[1]
            all_changed.add(rel_p)
            if status_code.startswith("D"):
                deleted.append(rel_p)
            else:
                added_or_modified.append(rel_p)

        overlap = all_changed & dirty_tracked
        if overlap:
            return False, f"Primary worktree has overlapping staged/modified files: {sorted(overlap)}"

        # Atomically advance target ref while preserving unrelated staged/modified entries in primary index.
        # IMPORTANT (Windows NTFS): remove deleted paths BEFORE checking out added/modified paths so
        # case-only renames (`templates/email.md` -> `templates/Email.md`) never unlink the new casing.
        upd = self._git("update-ref", expected_ref, new_main_sha, old_main_sha)
        if upd.returncode != 0:
            return False, f"git update-ref failed: {upd.stderr.strip()}"

        if deleted:
            rm = self._git("rm", "-f", "--ignore-unmatch", "--", *deleted)
            if rm.returncode != 0:
                self._git("update-ref", expected_ref, old_main_sha, new_main_sha)
                return False, f"git rm of deleted promoted paths failed: {rm.stderr.strip()}"
        if added_or_modified:
            co = self._git("checkout", new_main_sha, "--", *added_or_modified)
            if co.returncode != 0:
                # Roll back ref on unexpected failure
                self._git("update-ref", expected_ref, old_main_sha, new_main_sha)
                return False, f"git checkout of promoted paths failed: {co.stderr.strip()}"

        return True, ""

    def process_speculative_batch(self, pr_refs: Sequence[str]) -> BatchQueueReport:
        """Process a batch of concurrent PRs speculatively using binary bisection.

        - Evaluates all queued PRs together in memory first (`git merge-tree --write-tree --messages`).
        - If the combined batch passes all NTFS/Win32/submodule/AST/verification checks, promotes
          the entire batch in a single verified pass.
        - Otherwise, recursively bisects (`mid = len // 2`) in FIFO priority order, expelling ONLY
          culprit PR(s) while promoting all compatible PRs and keeping `main` 100% healthy.
        """
        t_batch0 = time.perf_counter()
        pr_list = list(pr_refs)
        dirty_before = self._status_porcelain()

        lock_ctx = FileQueueLock(self.lock_path, timeout_s=self.lock_timeout_s)
        try:
            lock_ctx.__enter__()
        except TimeoutError as exc:
            main_sha = self._rev_parse(self.target_branch)
            decisions: list[QueueDecision] = []
            for ref in pr_list:
                pr_sha = self._rev_parse(ref)
                decisions.append(
                    QueueDecision(
                        pr_ref=ref,
                        target_branch=self.target_branch,
                        main_before_sha=main_sha,
                        main_after_sha=main_sha,
                        pr_tip_sha=pr_sha,
                        merged_tree_sha=None,
                        ephemeral_commit_sha=None,
                        status="LOCK_CONTENTION",
                        exit_code=EXIT_LOCK_TIMEOUT,
                        conflict_details=str(exc),
                        worktree_dirty_before_gate=dirty_before,
                        worktree_dirty_after_gate=self._status_porcelain(),
                        timings=StageTiming(total_ms=round((time.perf_counter() - t_batch0) * 1000.0, 3)),
                    )
                )
            return BatchQueueReport(
                target_branch=self.target_branch,
                main_before_sha=main_sha,
                main_after_sha=main_sha,
                queued_prs=pr_list,
                promoted_prs=[],
                expelled_prs=pr_list,
                decisions=decisions,
                speculative_checks=0,
                bisection_splits=0,
                total_ms=round((time.perf_counter() - t_batch0) * 1000.0, 3),
                reaped_stale_lock=False,
            )

        try:
            reaped_lock = lock_ctx.reaped_stale_lock
            main_initial_sha = self._rev_parse(self.target_branch)
            pr_items: list[tuple[str, str]] = [(ref, self._rev_parse(ref)) for ref in pr_list]
            known_roots = self._collect_known_roots(main_initial_sha, [sha for _, sha in pr_items])
            base_paths = [e.path for e in self._list_tree_entries(main_initial_sha)]
            base_has_tests = self._has_python_tests(base_paths)

            pr_commits_map: dict[str, list[str]] = {}
            for ref, pr_sha in pr_items:
                rc_proc = self._git("rev-list", "--reverse", f"{main_initial_sha}..{pr_sha}")
                pr_commits_map[ref] = [ln.strip() for ln in rc_proc.stdout.splitlines() if ln.strip()]

            speculative_checks = 0
            bisection_splits = 0
            decisions_by_ref: dict[str, QueueDecision] = {}
            promoted_refs: list[str] = []
            expelled_refs: list[str] = []

            def _bisect_accept(
                curr_main_sha: str,
                candidates: Sequence[tuple[str, str]],
            ) -> str:
                nonlocal speculative_checks, bisection_splits
                if not candidates:
                    return curr_main_sha

                speculative_checks += 1
                ev = self._speculative_eval(
                    base_commit_sha=curr_main_sha,
                    pr_items=candidates,
                    known_internal_roots=known_roots,
                    base_has_tests=base_has_tests,
                )

                if ev.ok:
                    assert ev.ephemeral_commit_sha is not None
                    t_promo = time.perf_counter()
                    label = "+".join(ref for ref, _ in candidates)
                    ok_promo, promo_err = self._promote_verified_commit(
                        old_main_sha=curr_main_sha,
                        new_main_sha=ev.ephemeral_commit_sha,
                        pr_ref=label,
                        pr_tip_sha=candidates[-1][1],
                    )
                    promo_ms = round((time.perf_counter() - t_promo) * 1000.0, 3)
                    ev.timings.promote_merge_ms = promo_ms
                    ev.timings.total_ms = round(ev.timings.total_ms + promo_ms, 3)

                    if not ok_promo:
                        for ref, pr_sha in candidates:
                            expelled_refs.append(ref)
                            decisions_by_ref[ref] = QueueDecision(
                                pr_ref=ref,
                                target_branch=self.target_branch,
                                main_before_sha=curr_main_sha,
                                main_after_sha=curr_main_sha,
                                pr_tip_sha=pr_sha,
                                merged_tree_sha=ev.merged_tree_sha,
                                ephemeral_commit_sha=ev.ephemeral_commit_sha,
                                status="PRIMARY_WORKTREE_CONFLICT",
                                exit_code=EXIT_WORKTREE_BUSY,
                                conflict_details=promo_err,
                                worktree_dirty_before_gate=dirty_before,
                                worktree_dirty_after_gate=self._status_porcelain(),
                                reaped_stale_lock=reaped_lock,
                                timings=ev.timings,
                            )
                        return curr_main_sha

                    new_main_sha = self._rev_parse(self.target_branch)
                    dirty_after = self._status_porcelain()
                    for ref, pr_sha in candidates:
                        preserved: list[str] = []
                        for csha in pr_commits_map.get(ref, []):
                            if self._git("merge-base", "--is-ancestor", csha, new_main_sha).returncode == 0:
                                preserved.append(csha)
                        promoted_refs.append(ref)
                        decisions_by_ref[ref] = QueueDecision(
                            pr_ref=ref,
                            target_branch=self.target_branch,
                            main_before_sha=curr_main_sha,
                            main_after_sha=new_main_sha,
                            pr_tip_sha=pr_sha,
                            merged_tree_sha=ev.merged_tree_sha,
                            ephemeral_commit_sha=ev.ephemeral_commit_sha,
                            status="PROMOTED",
                            exit_code=EXIT_PROMOTED,
                            suite_returncode=ev.suite_returncode,
                            suite_stdout=ev.suite_stdout,
                            suite_stderr=ev.suite_stderr,
                            worktree_dirty_before_gate=dirty_before,
                            worktree_dirty_after_gate=dirty_after,
                            preserved_pr_commit_shas=preserved,
                            reaped_stale_lock=reaped_lock,
                            timings=ev.timings,
                        )
                    return new_main_sha

                if len(candidates) == 1:
                    ref, pr_sha = candidates[0]
                    expelled_refs.append(ref)
                    decisions_by_ref[ref] = QueueDecision(
                        pr_ref=ref,
                        target_branch=self.target_branch,
                        main_before_sha=curr_main_sha,
                        main_after_sha=self._rev_parse(self.target_branch),
                        pr_tip_sha=pr_sha,
                        merged_tree_sha=ev.merged_tree_sha,
                        ephemeral_commit_sha=ev.ephemeral_commit_sha,
                        status=ev.status,
                        exit_code=ev.exit_code,
                        conflict_details=ev.conflict_details,
                        case_collisions=ev.case_collisions,
                        win32_hazards=ev.win32_hazards,
                        orphan_submodules=ev.orphan_submodules,
                        semantic_violations=ev.semantic_violations,
                        suite_returncode=ev.suite_returncode,
                        suite_stdout=ev.suite_stdout,
                        suite_stderr=ev.suite_stderr,
                        worktree_dirty_before_gate=dirty_before,
                        worktree_dirty_after_gate=self._status_porcelain(),
                        reaped_stale_lock=reaped_lock,
                        timings=ev.timings,
                    )
                    return curr_main_sha

                # Binary bisection in strict FIFO order
                bisection_splits += 1
                mid = len(candidates) // 2
                left_half = candidates[:mid]
                right_half = candidates[mid:]
                after_left_sha = _bisect_accept(curr_main_sha, left_half)
                return _bisect_accept(after_left_sha, right_half)

            final_main_sha = _bisect_accept(main_initial_sha, pr_items)
            ordered_decisions = [decisions_by_ref[ref] for ref in pr_list]
            return BatchQueueReport(
                target_branch=self.target_branch,
                main_before_sha=main_initial_sha,
                main_after_sha=final_main_sha,
                queued_prs=pr_list,
                promoted_prs=promoted_refs,
                expelled_prs=expelled_refs,
                decisions=ordered_decisions,
                speculative_checks=speculative_checks,
                bisection_splits=bisection_splits,
                total_ms=round((time.perf_counter() - t_batch0) * 1000.0, 3),
                reaped_stale_lock=reaped_lock,
            )
        finally:
            lock_ctx.__exit__(None, None, None)

    def evaluate_and_promote(self, pr_ref: str) -> QueueDecision:
        """Evaluate and promote a single PR (compatibility wrapper over speculative queue)."""
        return self.process_speculative_batch([pr_ref]).decisions[0]

    def process_queue(self, pr_refs: Sequence[str], speculative: bool = True) -> list[QueueDecision]:
        """Process candidate PR refs using speculative binary bisection (or serial fallback)."""
        if speculative:
            return self.process_speculative_batch(pr_refs).decisions
        return [self.evaluate_and_promote(ref) for ref in pr_refs]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Speculative anti-skew semantic merge queue with binary bisection over "
            "`git merge-tree --write-tree --messages`."
        )
    )
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Path to target Git repository.")
    parser.add_argument("--target", default="main", help="Target integration branch (default: main).")
    parser.add_argument(
        "--pr",
        dest="prs",
        action="append",
        required=True,
        help="Candidate PR branch or commit ref (repeatable in FIFO queue order).",
    )
    parser.add_argument(
        "--verify-cmd",
        dest="verify_cmds",
        action="append",
        help="Verification command string (Windows-safe parsing); omit for default compileall + pytest.",
    )
    parser.add_argument(
        "--no-verify-cmds",
        action="store_true",
        help="Skip runtime verification commands (pure in-memory merge-tree + NTFS + AST mode).",
    )
    parser.add_argument(
        "--allow-case-collisions",
        action="store_true",
        help="Disable NTFS/APFS case-folding collision guard.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON batch report to stdout.")
    args = parser.parse_args(argv)

    verify_commands: list[list[str]] | None = None
    if args.no_verify_cmds:
        verify_commands = []
    elif args.verify_cmds:
        verify_commands = [parse_verify_command(cmd) for cmd in args.verify_cmds]

    queue = SmardSemanticMergeQueue(
        repo_dir=args.repo,
        target_branch=args.target,
        verify_commands=verify_commands,
        enforce_case_insensitive_fs=not args.allow_case_collisions,
    )
    report = queue.process_speculative_batch(args.prs)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        for dec in report.decisions:
            print(
                f"[{dec.status}] pr={dec.pr_ref} exit={dec.exit_code} "
                f"main={dec.main_before_sha[:8]}->{dec.main_after_sha[:8]} "
                f"total_ms={dec.timings.total_ms:.2f}"
            )

    for dec in report.decisions:
        if dec.exit_code != EXIT_PROMOTED:
            return dec.exit_code
    return EXIT_PROMOTED


if __name__ == "__main__":
    raise SystemExit(main())
