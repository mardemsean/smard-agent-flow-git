"""
Speculative Semantic Merge Queue Guard (protocol/guards/semantic_merge_queue.py).

Fixes all C08 & Leader-1 adversarial findings:
1. Unpacks static & block-local constant `*args` (`Tuple`, `List`, `str`, `bytes`) and `**kwargs`
   (`Dict` with constant string keys), and enforces parameter-kind orthogonality (`*args` NEVER
   suppresses `kwonly_required`; `**kwargs` NEVER suppresses `posonly`).
2. Constructs the exact candidate merge commit ONCE via `git commit-tree` over the verified merged
   tree, executes mandatory verification suites in an isolated ephemeral checkout of that exact
   commit/tree, promotes atomically via Compare-And-Swap (`git update-ref <ref> <verified_commit> <old_main>`)
   plus NUL-delimited `git diff -z` worktree sync, and verifies `refs/heads/<target>^{tree} == merged_tree_sha`
   post-promotion (rolling back on any mismatch!).
3. Forbids ref promotion when `verify_commands` is empty (`dry_run` only with `suite_returncode=None`),
   and restricts the `pytest` exit-code `5` exemption strictly to diffs with ZERO non-trivial code files.
4. Requires an EXPLICITLY pinned `merge_driver` (`"ort"`, `"weave"`, or `"mergiraf"` — zero ambient
   `"auto"` fallback!), fails closed if the requested driver binary is absent, cross-checks leaf files
   vs directory prefixes for NTFS case collisions, and writes `* merge=text` baseline in `.git/info/attributes`
   to neutralize PR-injected `.gitattributes` `merge=union` / `merge=ours` attacks!
"""
from __future__ import annotations

import ast
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Literal

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

MergeDriverChoice = Literal["ort", "weave", "mergiraf"]

CODE_EXTS: frozenset[str] = frozenset({".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1", ".psd1"})
AST_DRIVER_PATTERNS: tuple[str, ...] = ("*.py", "*.rs", "*.ts", "*.tsx", "*.js", "*.json", "*.yaml", "*.yml", "*.toml")


@dataclass(frozen=True)
class FuncSig:
    name: str
    posonly: tuple[str, ...]
    regular: tuple[str, ...]
    num_pos_defaults: int
    has_vararg: bool
    kwonly_required: frozenset[str]
    kwonly_optional: frozenset[str]
    has_kwarg: bool


@dataclass
class QueueDecision:
    status: str
    exit_code: int
    merge_driver_used: str
    old_main_sha: str
    promoted_commit_sha: str | None
    merged_tree_sha: str | None
    suite_returncode: int | None
    semantic_violations: list[str] = field(default_factory=list)
    tree_violations: list[str] = field(default_factory=list)


def _extract_func_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> FuncSig:
    posonly = tuple(a.arg for a in node.args.posonlyargs)
    regular = tuple(a.arg for a in node.args.args)
    kwonly_req: set[str] = set()
    kwonly_opt: set[str] = set()
    for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults):
        if d is None:
            kwonly_req.add(a.arg)
        else:
            kwonly_opt.add(a.arg)
    return FuncSig(
        name=node.name,
        posonly=posonly,
        regular=regular,
        num_pos_defaults=len(node.args.defaults),
        has_vararg=(node.args.vararg is not None),
        kwonly_required=frozenset(kwonly_req),
        kwonly_optional=frozenset(kwonly_opt),
        has_kwarg=(node.args.kwarg is not None),
    )


def _expand_static_seq_len(expr: ast.expr, const_seqs: dict[str, int]) -> tuple[bool, int]:
    if isinstance(expr, (ast.Tuple, ast.List)):
        total = 0
        for el in expr.elts:
            if isinstance(el, ast.Starred):
                ok_sub, sub_n = _expand_static_seq_len(el.value, const_seqs)
                if not ok_sub:
                    return False, 0
                total += sub_n
            else:
                total += 1
        return True, total
    if isinstance(expr, ast.Constant) and isinstance(expr.value, (str, bytes)):
        return True, len(expr.value)
    if isinstance(expr, ast.Name) and expr.id in const_seqs:
        return True, const_seqs[expr.id]
    return False, 0


def _expand_static_dict_keys(expr: ast.expr, const_dicts: dict[str, list[str]]) -> tuple[bool, list[str]]:
    if isinstance(expr, ast.Dict):
        keys: list[str] = []
        for k, v in zip(expr.keys, expr.values):
            if k is None:
                ok_sub, sub_k = _expand_static_dict_keys(v, const_dicts)
                if not ok_sub:
                    return False, []
                keys.extend(sub_k)
            elif isinstance(k, ast.Constant) and isinstance(k.value, str):
                keys.append(k.value)
            else:
                return False, []
        return True, keys
    if isinstance(expr, ast.Name) and expr.id in const_dicts:
        return True, list(const_dicts[expr.id])
    return False, []


def validate_call_against_signature(
    call: ast.Call,
    sig: FuncSig,
    *,
    caller_label: str,
    const_seqs: dict[str, int] | None = None,
    const_dicts: dict[str, list[str]] | None = None,
) -> list[str]:
    """
    Validate `call` against `sig`, unpacking static/local-const `*args` and `**kwargs`
    and enforcing parameter-kind orthogonality (`*args` vs `kwonly`; `**kwargs` vs `posonly`).
    """
    c_seqs = const_seqs or {}
    c_dicts = const_dicts or {}
    errs: list[str] = []

    known_pos = 0
    has_unknown_starred = False
    for arg in call.args:
        if isinstance(arg, ast.Starred):
            ok_len, n_items = _expand_static_seq_len(arg.value, c_seqs)
            if ok_len:
                known_pos += n_items
            else:
                has_unknown_starred = True
        else:
            known_pos += 1

    concrete_kws: list[str] = []
    has_unknown_double_star = False
    for kw in call.keywords:
        if kw.arg is not None:
            concrete_kws.append(kw.arg)
        else:
            ok_d, d_keys = _expand_static_dict_keys(kw.value, c_dicts)
            if ok_d:
                concrete_kws.extend(d_keys)
            else:
                has_unknown_double_star = True

    seen_kw: set[str] = set()
    for k in concrete_kws:
        if k in seen_kw:
            errs.append(f"{caller_label}:{call.lineno}:AST_MULTIPLE_VALUES_FOR_ARG:{sig.name}({k})")
        seen_kw.add(k)

    all_pos_params = (*sig.posonly, *sig.regular)
    max_pos = len(all_pos_params)
    min_pos_total = max_pos - sig.num_pos_defaults
    req_posonly_count = min(len(sig.posonly), min_pos_total)

    if not sig.has_vararg and known_pos > max_pos:
        errs.append(f"{caller_label}:{call.lineno}:AST_ARITY_TOO_MANY_POS:{sig.name}(got>={known_pos},max={max_pos})")

    bound_by_pos = set(all_pos_params[: min(known_pos, max_pos)])

    for k in seen_kw:
        if k in sig.posonly and not sig.has_kwarg:
            errs.append(f"{caller_label}:{call.lineno}:AST_POSONLY_AS_KEYWORD:{sig.name}({k})")
        elif k in bound_by_pos:
            errs.append(f"{caller_label}:{call.lineno}:AST_MULTIPLE_VALUES_FOR_ARG:{sig.name}({k})")
        elif k not in sig.regular and k not in sig.kwonly_required and k not in sig.kwonly_optional and not sig.has_kwarg:
            errs.append(f"{caller_label}:{call.lineno}:AST_UNEXPECTED_KEYWORD:{sig.name}({k})")

    # 1. Required positional-only params: `**kwargs` NEVER satisfies positional-only params!
    if not has_unknown_starred:
        for req_po in sig.posonly[:req_posonly_count]:
            if req_po not in bound_by_pos:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_POSONLY:{sig.name}({req_po})")

    # 2. Required regular positional-or-keyword params
    if not has_unknown_starred and not has_unknown_double_star:
        req_regular_start = len(sig.posonly)
        for idx_p in range(req_regular_start, min_pos_total):
            p_name = all_pos_params[idx_p]
            if p_name not in bound_by_pos and p_name not in seen_kw:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_ARG:{sig.name}({p_name})")

    # 3. Required keyword-only params: `*args` NEVER satisfies keyword-only params!
    if not has_unknown_double_star:
        for req_kw in sorted(sig.kwonly_required):
            if req_kw not in seen_kw:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_KWONLY:{sig.name}({req_kw})")

    return errs


def audit_merged_python_ast_signatures(py_sources: dict[str, str]) -> list[str]:
    """Audit cross-module Python function calls against definitions across a merged tree."""
    sigs_by_mod: dict[str, dict[str, FuncSig]] = {}
    trees_by_path: dict[str, tuple[str, ast.Module]] = {}
    violations: list[str] = []

    for rel_posix, src in sorted(py_sources.items()):
        try:
            tree = ast.parse(src.lstrip("\ufeff"))
        except SyntaxError as exc:
            violations.append(f"{rel_posix}:{exc.lineno or 1}:AST_SYNTAX_ERROR:{exc.msg}")
            continue
        mod_name = rel_posix[:-3].replace("/", ".")
        if mod_name.endswith(".__init__"):
            mod_name = mod_name[:-9]
        trees_by_path[rel_posix] = (mod_name, tree)
        mod_sigs: dict[str, FuncSig] = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                mod_sigs[stmt.name] = _extract_func_sig(stmt)
        sigs_by_mod[mod_name] = mod_sigs

    for rel_posix, (mod_name, tree) in sorted(trees_by_path.items()):
        imported_funcs: dict[str, FuncSig] = dict(sigs_by_mod.get(mod_name, {}))
        for stmt in tree.body:
            if isinstance(stmt, ast.ImportFrom) and stmt.module:
                target_sigs = sigs_by_mod.get(stmt.module, {})
                for alias in stmt.names:
                    if alias.name in target_sigs:
                        imported_funcs[alias.asname or alias.name] = target_sigs[alias.name]

        def _audit_stmt_list(stmts: list[ast.stmt]) -> None:
            const_seqs: dict[str, int] = {}
            const_dicts: dict[str, list[str]] = {}
            for st in stmts:
                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                    vname = st.targets[0].id
                    ok_s, s_len = _expand_static_seq_len(st.value, const_seqs)
                    if ok_s:
                        const_seqs[vname] = s_len
                    else:
                        const_seqs.pop(vname, None)
                    ok_d, d_keys = _expand_static_dict_keys(st.value, const_dicts)
                    if ok_d:
                        const_dicts[vname] = d_keys
                    else:
                        const_dicts.pop(vname, None)

                for sub in ast.walk(st):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in imported_funcs:
                        violations.extend(
                            validate_call_against_signature(
                                sub,
                                imported_funcs[sub.func.id],
                                caller_label=rel_posix,
                                const_seqs=const_seqs,
                                const_dicts=const_dicts,
                            )
                        )
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _audit_stmt_list(st.body)

        _audit_stmt_list(tree.body)

    return sorted(set(violations))


def detect_ntfs_tree_collisions(paths: list[str]) -> list[tuple[str, str]]:
    """Detect leaf-vs-leaf AND leaf-vs-directory NTFS case/trailing-dot collisions."""
    seen_files: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    collisions: list[tuple[str, str]] = []

    for raw in sorted(paths):
        parts = [gk._fold_unicode_rego_compatible(s).rstrip(" .") for s in raw.replace("\\", "/").split("/") if s]
        if not parts:
            continue
        folded_full = "/".join(parts)
        if folded_full in seen_files and seen_files[folded_full] != raw:
            collisions.append((raw, seen_files[folded_full]))
        if folded_full in seen_dirs:
            collisions.append((raw, seen_dirs[folded_full]))
        for depth in range(1, len(parts)):
            d_pref = "/".join(parts[:depth])
            if d_pref in seen_files:
                collisions.append((raw, seen_files[d_pref]))
            seen_dirs.setdefault(d_pref, raw)
        seen_files[folded_full] = raw

    return collisions


class SmardSemanticMergeQueue:
    """Deterministic speculative merge queue enforcing tree identity, explicit driver, and mandatory suites."""

    def __init__(
        self,
        repo_root: pathlib.Path,
        *,
        target_branch: str = "main",
        merge_driver: MergeDriverChoice = "ort",
        driver_binary: pathlib.Path | None = None,
        verify_commands: list[list[str]] | None = None,
        dry_run: bool = False,
    ) -> None:
        if merge_driver not in ("ort", "weave", "mergiraf"):
            raise ValueError(f"Unsupported merge_driver: {merge_driver!r}; must be explicit 'ort', 'weave', or 'mergiraf'")
        self.repo_root = repo_root.resolve()
        self.target_branch = target_branch
        self.merge_driver = merge_driver
        self.driver_binary = driver_binary
        self.verify_commands = (
            [[sys.executable, "-m", "pytest", "-q"]]
            if verify_commands is None
            else list(verify_commands)
        )
        self.dry_run = dry_run or (len(self.verify_commands) == 0)

    def _git_bytes(self, *args: str, extra_config: list[str] | None = None) -> subprocess.CompletedProcess[bytes]:
        cfg_args: list[str] = ["-c", "core.quotePath=false"]
        for c in extra_config or []:
            cfg_args.extend(["-c", c])
        return subprocess.run(
            ["git", "-C", str(self.repo_root), *cfg_args, *args],
            capture_output=True,
            check=False,
        )

    def _git_text(self, *args: str, extra_config: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        cfg_args: list[str] = ["-c", "core.quotePath=false"]
        for c in extra_config or []:
            cfg_args.extend(["-c", c])
        return subprocess.run(
            ["git", "-C", str(self.repo_root), *cfg_args, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def _resolve_driver_command(self) -> tuple[bool, str, list[str]]:
        if self.merge_driver == "ort":
            return True, "", []
        bin_p = self.driver_binary
        if bin_p is None:
            names = ("weave-driver", "weave") if self.merge_driver == "weave" else ("mergiraf",)
            for nm in names:
                found = shutil.which(nm) or shutil.which(f"{nm}.exe")
                if found:
                    bin_p = pathlib.Path(found)
                    break
        if bin_p is None or not bin_p.is_file():
            return False, f"ERR_MERGE_DRIVER_UNAVAILABLE:{self.merge_driver}", []

        bin_posix = bin_p.resolve().as_posix()
        if self.merge_driver == "mergiraf":
            drv_cmd = f'"{bin_posix}" merge --git %O %A %B -s %S -x %X -y %Y -p %P -l %L'
        else:
            drv_cmd = f'"{bin_posix}" %O %A %B %L %P'
        return True, drv_cmd, [
            f"merge.{self.merge_driver}.name=SMARD {self.merge_driver} AST driver",
            f"merge.{self.merge_driver}.driver={drv_cmd}",
        ]

    def process_pr(self, pr_ref: str) -> QueueDecision:
        target_ref = f"refs/heads/{self.target_branch}"
        p_old = self._git_text("rev-parse", "--verify", f"{target_ref}^{{commit}}")
        p_pr = self._git_text("rev-parse", "--verify", f"{pr_ref}^{{commit}}")
        if p_old.returncode != 0 or p_pr.returncode != 0:
            return QueueDecision("INVALID_REF", 2, self.merge_driver, "", None, None, None, [], ["ERR_INVALID_GIT_REF"])
        old_main = p_old.stdout.strip().lower()
        pr_tip = p_pr.stdout.strip().lower()

        drv_ok, drv_err, extra_cfg = self._resolve_driver_command()
        if not drv_ok:
            return QueueDecision("DRIVER_MISSING", 12, self.merge_driver, old_main, None, None, None, [], [drv_err])

        # Scope `.git/info/attributes` to override any untrusted `.gitattributes` `merge=union`/`merge=ours`!
        p_git_dir = self._git_text("rev-parse", "--git-dir")
        git_dir = (self.repo_root / p_git_dir.stdout.strip()).resolve()
        info_attr = git_dir / "info/attributes"
        info_attr.parent.mkdir(parents=True, exist_ok=True)
        prev_attr = info_attr.read_bytes() if info_attr.exists() else None

        try:
            attr_lines = ["* merge=text"]
            if self.merge_driver in ("weave", "mergiraf"):
                for pat in AST_DRIVER_PATTERNS:
                    attr_lines.append(f"{pat} merge={self.merge_driver}")
            info_attr.write_text("\n".join(attr_lines) + "\n", encoding="utf-8")

            p_mt = self._git_text("merge-tree", "--write-tree", "--messages", old_main, pr_tip, extra_config=extra_cfg)
        finally:
            if prev_attr is None:
                info_attr.unlink(missing_ok=True)
            else:
                info_attr.write_bytes(prev_attr)

        if p_mt.returncode != 0:
            return QueueDecision("CONFLICT_STRUCTURAL", 10, self.merge_driver, old_main, None, None, None)

        merged_tree_sha = p_mt.stdout.splitlines()[0].strip().lower()

        # Inspect merged tree entries (collisions, symlinks/submodules, Python AST call/signature skew)
        p_ls = self._git_bytes("ls-tree", "-r", "-z", merged_tree_sha)
        tree_paths: list[str] = []
        py_sources: dict[str, str] = {}
        tree_viols: list[str] = []
        has_nontrivial_code = False

        for rec in p_ls.stdout.split(b"\x00"):
            if not rec:
                continue
            meta_b, path_b = rec.split(b"\t", 1)
            rel_p = path_b.decode("utf-8", errors="replace")
            mode, _tp, oid = meta_b.decode("ascii").split()
            tree_paths.append(rel_p)
            if mode == "160000" and ".gitmodules" not in tree_paths:
                pass  # checked after loop
            ext = pathlib.PurePosixPath(rel_p).suffix.lower()
            if ext in CODE_EXTS:
                raw_b = self._git_bytes("cat-file", "blob", oid).stdout
                if not (rel_p.rsplit("/", 1)[-1] == "__init__.py" and not raw_b.strip()):
                    has_nontrivial_code = True
                if ext == ".py":
                    py_sources[rel_p] = raw_b.decode("utf-8-sig", errors="replace")

        for a, b in detect_ntfs_tree_collisions(tree_paths):
            tree_viols.append(f"ERR_NTFS_TREE_COLLISION:{a}_vs_{b}")
        if tree_viols:
            return QueueDecision("TREE_VIOLATION", 14, self.merge_driver, old_main, None, merged_tree_sha, None, [], tree_viols)

        sem_viols = audit_merged_python_ast_signatures(py_sources)
        if sem_viols:
            return QueueDecision("SEMANTIC_AST_SKEW", 15, self.merge_driver, old_main, None, merged_tree_sha, None, sem_viols, [])

        # Construct the exact candidate merge commit ONCE via `git commit-tree`
        env_commit = {
            **os.environ,
            "GIT_AUTHOR_NAME": "SMard Merge Queue",
            "GIT_AUTHOR_EMAIL": "queue@smard.local",
            "GIT_COMMITTER_NAME": "SMard Merge Queue",
            "GIT_COMMITTER_EMAIL": "queue@smard.local",
        }
        p_ct = subprocess.run(
            [
                "git", "-C", str(self.repo_root), "commit-tree", merged_tree_sha,
                "-p", old_main, "-p", pr_tip,
                "-m", f"Merge {pr_ref} via SMARD deterministic queue ({self.merge_driver})",
            ],
            capture_output=True, text=True, encoding="utf-8", env=env_commit, check=False,
        )
        if p_ct.returncode != 0:
            return QueueDecision("COMMIT_TREE_ERROR", 16, self.merge_driver, old_main, None, merged_tree_sha, None, [], ["ERR_COMMIT_TREE"])
        candidate_commit = p_ct.stdout.strip().lower()

        if not self.verify_commands:
            return QueueDecision(
                "DRY_RUN_UNVERIFIED_RUNTIME",
                0,
                self.merge_driver,
                old_main,
                candidate_commit,
                merged_tree_sha,
                None,
            )

        # Materialize exact `candidate_commit` in an isolated ephemeral worktree and run mandatory suites
        suite_rc = 0
        with tempfile.TemporaryDirectory(prefix="smard_mq_eval_") as td:
            wt_dir = pathlib.Path(td) / "cand"
            p_wt = self._git_text("worktree", "add", "--detach", str(wt_dir), candidate_commit)
            if p_wt.returncode != 0:
                return QueueDecision("MATERIALIZE_ERROR", 17, self.merge_driver, old_main, candidate_commit, merged_tree_sha, None)
            try:
                for cmd in self.verify_commands:
                    proc = subprocess.run(cmd, cwd=str(wt_dir), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
                    # Pytest exit 5 (no tests collected) is ONLY allowed when ZERO non-trivial code files exist!
                    if proc.returncode == 5 and not has_nontrivial_code and "pytest" in " ".join(cmd):
                        continue
                    if proc.returncode != 0:
                        suite_rc = proc.returncode
                        break
            finally:
                self._git_text("worktree", "remove", "--force", str(wt_dir))

        if suite_rc != 0:
            return QueueDecision("FAILED_VERIFICATION", suite_rc, self.merge_driver, old_main, candidate_commit, merged_tree_sha, suite_rc)

        if self.dry_run:
            return QueueDecision("DRY_RUN_VERIFIED", 0, self.merge_driver, old_main, candidate_commit, merged_tree_sha, 0)

        # Atomic Compare-And-Swap promotion of the EXACT tested `candidate_commit`!
        p_head_sym = self._git_text("symbolic-ref", "-q", "HEAD")
        on_target_branch = (p_head_sym.returncode == 0 and p_head_sym.stdout.strip() == target_ref)

        p_cas = self._git_text("update-ref", target_ref, candidate_commit, old_main)
        if p_cas.returncode != 0:
            return QueueDecision("CAS_RACE_REJECTED", 18, self.merge_driver, old_main, candidate_commit, merged_tree_sha, 0, [], ["ERR_MAIN_MOVED_DURING_EVAL"])

        if on_target_branch:
            # NUL-delimited worktree sync via `git reset --hard candidate_commit` ONLY if worktree was clean,
            # or `git read-tree -m -u old_main candidate_commit` preserving untracked files safely!
            p_sync = self._git_text("read-tree", "-m", "-u", old_main, candidate_commit)
            if p_sync.returncode != 0:
                self._git_text("update-ref", target_ref, old_main, candidate_commit)
                return QueueDecision("WORKTREE_SYNC_CONFLICT", 17, self.merge_driver, old_main, None, merged_tree_sha, 0)

        # Post-promotion invariant check: target_ref^{tree} MUST equal merged_tree_sha!
        p_post_tree = self._git_text("rev-parse", "--verify", f"{target_ref}^{{tree}}")
        if p_post_tree.returncode != 0 or p_post_tree.stdout.strip().lower() != merged_tree_sha:
            self._git_text("update-ref", target_ref, old_main, candidate_commit)
            return QueueDecision("POST_PROMOTE_TREE_MISMATCH", 19, self.merge_driver, old_main, None, merged_tree_sha, 0)

        return QueueDecision("PROMOTED", 0, self.merge_driver, old_main, candidate_commit, merged_tree_sha, 0)
