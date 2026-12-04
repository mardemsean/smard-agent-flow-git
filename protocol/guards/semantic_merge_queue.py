"""
Speculative Semantic Merge Queue Guard (protocol/guards/semantic_merge_queue.py).

Remediated guarantees (C08 + A7 + Arity/Scope Residuals):
1. Proven external merge driver invocation & zero silent `ort` fallback:
   - Resolves `$GIT_COMMON_DIR/info/attributes` via `git rev-parse --git-path info/attributes`
     under an exclusive cross-process lockfile (`smard_attr.lock`) so linked Git worktrees and
     concurrent queue runs are safe.
   - Wraps external AST merge drivers (`weave` standalone CLI via isolated 3-way `weave land --json`
     + `weave check`, or `mergiraf merge --git`) in a deterministic receipt + `GIT_TRACE2_EVENT`
     shim (`--_smard-driver-shim`), detecting broken/non-executable drivers (`DRIVER_EXEC_ERROR`,
     exit `13`) instead of silently falling back to `merge-ort` or mislabeling failures as structural
     conflicts.
   - Reports `merge_driver_used` truthfully (`"weave"`/`"mergiraf"` ONLY when the external driver
     was provably invoked with `rc == 0` on every 3-way overlapping AST file; `"ort"` when Git
     merged disjoint files purely at tree OID level), alongside `driver_invoked`,
     `driver_merged_paths`, and `effective_merge_mechanism`.
2. Flow-sensitive Python AST call-vs-signature arity & PEP 570 validator:
   - Enforces PEP 570 orthogonality (`posonly` keys ARE valid inside `**kwargs` when `has_kwarg=True`,
     whereas `**kwargs` never satisfies required `posonly` params and `*args` never satisfies
     required `kwonly` params).
   - Tracks mutable list/dict cell mutations (`append`, `extend`, `pop`, `insert`, `clear`, `update`,
     `setdefault`, `+=`, `*=`, `|=`, subscript/slice writes, aliasing, branch joins, loop/try/nested
     invalidation) so mutated containers never retain stale static arity.
3. Merged tree special-mode & NTFS collision audit + fail-closed `verify_commands` execution
   (`SUITE_EXEC_ERROR`, exit `127` on `OSError` / `TimeoutExpired`).
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from dataclasses import dataclass, field
import fnmatch
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Iterator, Literal

PROTOCOL_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

MergeDriverChoice = Literal["ort", "weave", "mergiraf"]

CODE_EXTS: frozenset[str] = frozenset({".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts", ".rs", ".ps1", ".psm1", ".psd1"})
AST_DRIVER_PATTERNS: tuple[str, ...] = ("*.py", "*.rs", "*.ts", "*.tsx", "*.js", "*.json", "*.yaml", "*.yml", "*.toml")
_MAX_TRACKED_SEQ_LEN = 4096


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
    driver_invoked: bool = False
    driver_merged_paths: list[str] = field(default_factory=list)
    effective_merge_mechanism: str = "none"


@dataclass
class _ListCell:
    items: list[None] | None


@dataclass
class _DictCell:
    keys: list[str] | None


@dataclass
class _ScopeEnv:
    imm_seqs: dict[str, int] = field(default_factory=dict)
    list_cells: dict[str, _ListCell] = field(default_factory=dict)
    dict_cells: dict[str, _DictCell] = field(default_factory=dict)

    def seq_map(self) -> dict[str, int]:
        out = dict(self.imm_seqs)
        for name, cell in self.list_cells.items():
            if cell.items is not None:
                out[name] = len(cell.items)
        return out

    def dict_map(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name, cell in self.dict_cells.items():
            if cell.keys is not None:
                out[name] = list(cell.keys)
        return out

    def unbind(self, name: str) -> None:
        self.imm_seqs.pop(name, None)
        self.list_cells.pop(name, None)
        self.dict_cells.pop(name, None)

    def invalidate_var_and_cell(self, name: str) -> None:
        if name in self.list_cells:
            self.list_cells[name].items = None
        if name in self.dict_cells:
            self.dict_cells[name].keys = None
        self.unbind(name)

    def clone(self) -> _ScopeEnv:
        l_memo: dict[int, _ListCell] = {}
        d_memo: dict[int, _DictCell] = {}
        new_lists: dict[str, _ListCell] = {}
        new_dicts: dict[str, _DictCell] = {}
        for k, lc in self.list_cells.items():
            cid = id(lc)
            if cid not in l_memo:
                l_memo[cid] = _ListCell(list(lc.items) if lc.items is not None else None)
            new_lists[k] = l_memo[cid]
        for k, dc in self.dict_cells.items():
            cid = id(dc)
            if cid not in d_memo:
                d_memo[cid] = _DictCell(list(dc.keys) if dc.keys is not None else None)
            new_dicts[k] = d_memo[cid]
        return _ScopeEnv(imm_seqs=dict(self.imm_seqs), list_cells=new_lists, dict_cells=new_dicts)


def _join_envs(a: _ScopeEnv, b: _ScopeEnv) -> _ScopeEnv:
    merged = _ScopeEnv()
    for k in set(a.imm_seqs) & set(b.imm_seqs):
        if a.imm_seqs[k] == b.imm_seqs[k]:
            merged.imm_seqs[k] = a.imm_seqs[k]
    for k in set(a.list_cells) & set(b.list_cells):
        la, lb = a.list_cells[k].items, b.list_cells[k].items
        if la is not None and lb is not None and len(la) == len(lb):
            merged.list_cells[k] = _ListCell([None] * len(la))
        else:
            merged.list_cells[k] = _ListCell(None)
    for k in set(a.dict_cells) & set(b.dict_cells):
        da, db = a.dict_cells[k].keys, b.dict_cells[k].keys
        if da is not None and db is not None and da == db:
            merged.dict_cells[k] = _DictCell(list(da))
        else:
            merged.dict_cells[k] = _DictCell(None)
    return merged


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
        if total > _MAX_TRACKED_SEQ_LEN:
            return False, 0
        return True, total
    if isinstance(expr, ast.Constant) and isinstance(expr.value, (str, bytes)):
        if len(expr.value) > _MAX_TRACKED_SEQ_LEN:
            return False, 0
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
        return True, list(dict.fromkeys(keys))
    if isinstance(expr, ast.Name) and expr.id in const_dicts:
        return True, list(dict.fromkeys(const_dicts[expr.id]))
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
    and enforcing PEP 570 parameter-kind orthogonality (`posonly` keys ARE allowed in `**kwargs`!).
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
        if k in sig.posonly:
            if not sig.has_kwarg:
                errs.append(f"{caller_label}:{call.lineno}:AST_POSONLY_AS_KEYWORD:{sig.name}({k})")
            continue
        if k in bound_by_pos:
            errs.append(f"{caller_label}:{call.lineno}:AST_MULTIPLE_VALUES_FOR_ARG:{sig.name}({k})")
        elif k not in sig.regular and k not in sig.kwonly_required and k not in sig.kwonly_optional and not sig.has_kwarg:
            errs.append(f"{caller_label}:{call.lineno}:AST_UNEXPECTED_KEYWORD:{sig.name}({k})")

    if not has_unknown_starred:
        for req_po in sig.posonly[:req_posonly_count]:
            if req_po not in bound_by_pos:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_POSONLY:{sig.name}({req_po})")

    if not has_unknown_starred and not has_unknown_double_star:
        req_regular_start = len(sig.posonly)
        for idx_p in range(req_regular_start, min_pos_total):
            p_name = all_pos_params[idx_p]
            if p_name not in bound_by_pos and p_name not in seen_kw:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_ARG:{sig.name}({p_name})")

    if not has_unknown_double_star:
        for req_kw in sorted(sig.kwonly_required):
            if req_kw not in seen_kw:
                errs.append(f"{caller_label}:{call.lineno}:AST_MISSING_REQUIRED_KWONLY:{sig.name}({req_kw})")

    return errs


def _is_const_int(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool)


def _extract_static_slice(sub: ast.expr) -> tuple[str, int | slice | str | None]:
    if _is_const_int(sub):
        assert isinstance(sub, ast.Constant) and isinstance(sub.value, int)
        return "int", sub.value
    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
        return "str", sub.value
    if isinstance(sub, ast.Slice):
        for bound in (sub.lower, sub.upper, sub.step):
            if bound is not None and not _is_const_int(bound):
                return "unknown", None
        lo = sub.lower.value if isinstance(sub.lower, ast.Constant) else None
        up = sub.upper.value if isinstance(sub.upper, ast.Constant) else None
        st = sub.step.value if isinstance(sub.step, ast.Constant) else None
        if st == 0:
            return "unknown", None
        return "slice", slice(lo, up, st)
    return "unknown", None


def _collect_target_names(target: ast.AST) -> set[str]:
    names: set[str] = set()
    if isinstance(target, ast.Name):
        names.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for el in target.elts:
            names.update(_collect_target_names(el))
    elif isinstance(target, ast.Starred):
        names.update(_collect_target_names(target.value))
    return names


def _collect_modified_or_mutated_names(stmts: list[ast.stmt]) -> set[str]:
    dirty: set[str] = set()
    for st in stmts:
        for node in ast.walk(st):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node is not st:
                    dirty.add(node.name)
                    continue
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    dirty.update(_collect_target_names(t))
                    if isinstance(t, (ast.Subscript, ast.Attribute)) and isinstance(t.value, ast.Name):
                        dirty.add(t.value.id)
            elif isinstance(node, ast.AnnAssign):
                dirty.update(_collect_target_names(node.target))
                if isinstance(node.target, (ast.Subscript, ast.Attribute)) and isinstance(node.target.value, ast.Name):
                    dirty.add(node.target.value.id)
            elif isinstance(node, ast.AugAssign):
                dirty.update(_collect_target_names(node.target))
                if isinstance(node.target, (ast.Subscript, ast.Attribute)) and isinstance(node.target.value, ast.Name):
                    dirty.add(node.target.value.id)
            elif isinstance(node, ast.Delete):
                for t in node.targets:
                    dirty.update(_collect_target_names(t))
                    if isinstance(t, (ast.Subscript, ast.Attribute)) and isinstance(t.value, ast.Name):
                        dirty.add(t.value.id)
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                dirty.add(node.target.id)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                dirty.update(_collect_target_names(node.target))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        dirty.update(_collect_target_names(item.optional_vars))
            elif isinstance(node, ast.ExceptHandler) and node.name:
                dirty.add(node.name)
            elif isinstance(node, ast.MatchAs) and node.name:
                dirty.add(node.name)
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                dirty.add(node.value.id)
            elif isinstance(node, ast.Call):
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        dirty.add(arg.id)
                for kw in node.keywords:
                    if kw.arg is not None and isinstance(kw.value, ast.Name):
                        dirty.add(kw.value.id)
    return dirty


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
                    if alias.name == "*":
                        imported_funcs.update(target_sigs)
                    elif alias.name in target_sigs:
                        imported_funcs[alias.asname or alias.name] = target_sigs[alias.name]

        def _apply_method_mutation(call: ast.Call, env: _ScopeEnv) -> bool:
            if not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
                return False
            obj_name = call.func.value.id
            meth = call.func.attr
            has_starred = any(isinstance(a, ast.Starred) for a in call.args) or any(kw.arg is None for kw in call.keywords)

            if obj_name in env.list_cells:
                lc = env.list_cells[obj_name]
                if lc.items is None:
                    return True
                if has_starred or (call.keywords and meth not in ("sort",)):
                    lc.items = None
                    return True
                if meth == "append" and len(call.args) == 1:
                    if len(lc.items) < _MAX_TRACKED_SEQ_LEN:
                        lc.items.append(None)
                    else:
                        lc.items = None
                elif meth == "insert" and len(call.args) == 2 and _is_const_int(call.args[0]):
                    if len(lc.items) < _MAX_TRACKED_SEQ_LEN:
                        lc.items.append(None)
                    else:
                        lc.items = None
                elif meth == "pop" and len(call.args) <= 1:
                    if len(lc.items) == 0:
                        lc.items = None
                    elif len(call.args) == 0:
                        lc.items.pop()
                    elif _is_const_int(call.args[0]):
                        idx = call.args[0].value  # type: ignore[attr-defined]
                        if -len(lc.items) <= idx < len(lc.items):
                            lc.items.pop(idx)
                        else:
                            lc.items = None
                    else:
                        lc.items = None
                elif meth == "clear" and len(call.args) == 0:
                    lc.items.clear()
                elif meth == "extend" and len(call.args) == 1:
                    ok_e, e_len = _expand_static_seq_len(call.args[0], env.seq_map())
                    if ok_e and len(lc.items) + e_len <= _MAX_TRACKED_SEQ_LEN:
                        lc.items.extend([None] * e_len)
                    else:
                        lc.items = None
                elif meth in ("reverse", "sort", "copy", "count", "index"):
                    pass
                else:
                    lc.items = None
                return True

            if obj_name in env.dict_cells:
                dc = env.dict_cells[obj_name]
                if dc.keys is None:
                    return True
                if meth == "clear" and not call.args and not call.keywords:
                    dc.keys = []
                elif meth == "pop" and not call.keywords and 1 <= len(call.args) <= 2:
                    if isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                        k_pop = call.args[0].value
                        if k_pop in dc.keys:
                            dc.keys.remove(k_pop)
                        elif len(call.args) == 1:
                            dc.keys = None
                    else:
                        dc.keys = None
                elif meth == "setdefault" and not call.keywords and 1 <= len(call.args) <= 2:
                    if isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                        k_sd = call.args[0].value
                        if k_sd not in dc.keys:
                            dc.keys.append(k_sd)
                    else:
                        dc.keys = None
                elif meth == "update" and len(call.args) <= 1:
                    new_k = list(dc.keys)
                    ok_u = True
                    if len(call.args) == 1:
                        if isinstance(call.args[0], ast.Starred):
                            ok_u = False
                        else:
                            ok_sub, sub_k = _expand_static_dict_keys(call.args[0], env.dict_map())
                            if ok_sub:
                                new_k.extend(sub_k)
                            else:
                                ok_u = False
                    for kw in call.keywords:
                        if kw.arg is not None:
                            new_k.append(kw.arg)
                        else:
                            ok_sub, sub_k = _expand_static_dict_keys(kw.value, env.dict_map())
                            if ok_sub:
                                new_k.extend(sub_k)
                            else:
                                ok_u = False
                    dc.keys = list(dict.fromkeys(new_k)) if ok_u else None
                elif meth in ("copy", "get", "keys", "values", "items"):
                    pass
                else:
                    dc.keys = None
                return True

            return False

        def _audit_expr(expr: ast.expr | None, env: _ScopeEnv) -> None:
            if expr is None:
                return
            if isinstance(expr, ast.NamedExpr):
                _audit_expr(expr.value, env)
                if isinstance(expr.target, ast.Name):
                    _bind_value_to_name(expr.target.id, expr.value, env)
                return
            if isinstance(expr, ast.Call):
                for a in expr.args:
                    _audit_expr(a.value if isinstance(a, ast.Starred) else a, env)
                for kw in expr.keywords:
                    _audit_expr(kw.value, env)
                if isinstance(expr.func, ast.Name) and expr.func.id in imported_funcs:
                    violations.extend(
                        validate_call_against_signature(
                            expr,
                            imported_funcs[expr.func.id],
                            caller_label=rel_posix,
                            const_seqs=env.seq_map(),
                            const_dicts=env.dict_map(),
                        )
                    )
                handled_mut = _apply_method_mutation(expr, env)
                if not handled_mut:
                    _audit_expr(expr.func, env)
                for a in expr.args:
                    if isinstance(a, ast.Name):
                        if a.id in env.list_cells:
                            env.list_cells[a.id].items = None
                        if a.id in env.dict_cells:
                            env.dict_cells[a.id].keys = None
                for kw in expr.keywords:
                    if kw.arg is not None and isinstance(kw.value, ast.Name):
                        if kw.value.id in env.list_cells:
                            env.list_cells[kw.value.id].items = None
                        if kw.value.id in env.dict_cells:
                            env.dict_cells[kw.value.id].keys = None
                return
            if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
                if expr.value.id in env.list_cells:
                    env.list_cells[expr.value.id].items = None
                if expr.value.id in env.dict_cells:
                    env.dict_cells[expr.value.id].keys = None
                return
            if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                comp_env = env.clone()
                for gen in expr.generators:
                    for tn in _collect_target_names(gen.target):
                        comp_env.unbind(tn)
                for child in ast.iter_child_nodes(expr):
                    if isinstance(child, ast.expr):
                        _audit_expr(child, comp_env)
                return
            for child in ast.iter_child_nodes(expr):
                if isinstance(child, ast.expr):
                    _audit_expr(child, env)

        def _bind_value_to_name(vname: str, val: ast.expr, env: _ScopeEnv) -> None:
            if isinstance(val, ast.Name):
                src = val.id
                if src == vname:
                    return
                env.unbind(vname)
                if src in env.imm_seqs:
                    env.imm_seqs[vname] = env.imm_seqs[src]
                elif src in env.list_cells:
                    env.list_cells[vname] = env.list_cells[src]
                elif src in env.dict_cells:
                    env.dict_cells[vname] = env.dict_cells[src]
                return

            seq_snapshot = env.seq_map()
            dict_snapshot = env.dict_map()
            env.unbind(vname)

            if isinstance(val, ast.List):
                ok_s, s_len = _expand_static_seq_len(val, seq_snapshot)
                env.list_cells[vname] = _ListCell([None] * s_len if ok_s else None)
                return
            if isinstance(val, (ast.Tuple, ast.Constant)):
                ok_s, s_len = _expand_static_seq_len(val, seq_snapshot)
                if ok_s:
                    env.imm_seqs[vname] = s_len
                return
            if isinstance(val, ast.Dict):
                ok_d, d_keys = _expand_static_dict_keys(val, dict_snapshot)
                env.dict_cells[vname] = _DictCell(d_keys if ok_d else None)
                return

        def _apply_subscript_assign(target: ast.Subscript, val: ast.expr | None, env: _ScopeEnv, *, is_delete: bool) -> None:
            _audit_expr(target.slice, env)
            if not isinstance(target.value, ast.Name):
                _audit_expr(target.value, env)
                return
            obj = target.value.id
            kind, parsed = _extract_static_slice(target.slice)
            if obj in env.list_cells:
                lc = env.list_cells[obj]
                if lc.items is None:
                    return
                if kind == "int" and isinstance(parsed, int):
                    if -len(lc.items) <= parsed < len(lc.items):
                        if is_delete:
                            del lc.items[parsed]
                    else:
                        lc.items = None
                elif kind == "slice" and isinstance(parsed, slice):
                    if is_delete:
                        del lc.items[parsed]
                    elif val is not None:
                        ok_v, v_len = _expand_static_seq_len(val, env.seq_map())
                        if ok_v and len(lc.items) + v_len <= _MAX_TRACKED_SEQ_LEN:
                            try:
                                lc.items[parsed] = [None] * v_len
                            except ValueError:
                                lc.items = None
                        else:
                            lc.items = None
                    else:
                        lc.items = None
                else:
                    lc.items = None
            elif obj in env.dict_cells:
                dc = env.dict_cells[obj]
                if dc.keys is None:
                    return
                if kind == "str" and isinstance(parsed, str):
                    if is_delete:
                        if parsed in dc.keys:
                            dc.keys.remove(parsed)
                        else:
                            dc.keys = None
                    else:
                        if parsed not in dc.keys:
                            dc.keys.append(parsed)
                else:
                    dc.keys = None

        def _audit_stmt_list(stmts: list[ast.stmt], env: _ScopeEnv) -> None:
            for st in stmts:
                if isinstance(st, ast.Assign):
                    _audit_expr(st.value, env)
                    for tgt in st.targets:
                        if isinstance(tgt, ast.Name):
                            _bind_value_to_name(tgt.id, st.value, env)
                        elif isinstance(tgt, ast.Subscript):
                            _apply_subscript_assign(tgt, st.value, env, is_delete=False)
                        else:
                            for tn in _collect_target_names(tgt):
                                env.unbind(tn)

                elif isinstance(st, ast.AnnAssign):
                    if st.value is not None:
                        _audit_expr(st.value, env)
                        if isinstance(st.target, ast.Name):
                            _bind_value_to_name(st.target.id, st.value, env)
                        elif isinstance(st.target, ast.Subscript):
                            _apply_subscript_assign(st.target, st.value, env, is_delete=False)
                        else:
                            for tn in _collect_target_names(st.target):
                                env.unbind(tn)

                elif isinstance(st, ast.AugAssign):
                    _audit_expr(st.value, env)
                    if isinstance(st.target, ast.Name):
                        vn = st.target.id
                        if isinstance(st.op, ast.Add):
                            ok_r, r_len = _expand_static_seq_len(st.value, env.seq_map())
                            if vn in env.list_cells:
                                lc = env.list_cells[vn]
                                if lc.items is not None and ok_r and len(lc.items) + r_len <= _MAX_TRACKED_SEQ_LEN:
                                    lc.items.extend([None] * r_len)
                                else:
                                    lc.items = None
                            elif vn in env.imm_seqs:
                                if ok_r and env.imm_seqs[vn] + r_len <= _MAX_TRACKED_SEQ_LEN:
                                    env.imm_seqs[vn] += r_len
                                else:
                                    env.unbind(vn)
                            else:
                                env.unbind(vn)
                        elif isinstance(st.op, ast.Mult) and _is_const_int(st.value):
                            factor = max(0, st.value.value)  # type: ignore[attr-defined]
                            if vn in env.list_cells:
                                lc = env.list_cells[vn]
                                if lc.items is not None and len(lc.items) * factor <= _MAX_TRACKED_SEQ_LEN:
                                    lc.items = [None] * (len(lc.items) * factor)
                                else:
                                    lc.items = None
                            elif vn in env.imm_seqs:
                                if env.imm_seqs[vn] * factor <= _MAX_TRACKED_SEQ_LEN:
                                    env.imm_seqs[vn] *= factor
                                else:
                                    env.unbind(vn)
                            else:
                                env.unbind(vn)
                        elif isinstance(st.op, ast.BitOr) and vn in env.dict_cells:
                            dc = env.dict_cells[vn]
                            ok_u, sub_k = _expand_static_dict_keys(st.value, env.dict_map())
                            if dc.keys is not None and ok_u:
                                dc.keys = list(dict.fromkeys([*dc.keys, *sub_k]))
                            else:
                                dc.keys = None
                        else:
                            env.invalidate_var_and_cell(vn)
                    elif isinstance(st.target, ast.Subscript) and isinstance(st.target.value, ast.Name):
                        obj = st.target.value.id
                        if obj in env.dict_cells and env.dict_cells[obj].keys is not None:
                            knd, prs = _extract_static_slice(st.target.slice)
                            if not (knd == "str" and isinstance(prs, str) and prs in env.dict_cells[obj].keys):
                                env.dict_cells[obj].keys = None

                elif isinstance(st, ast.Delete):
                    for tgt in st.targets:
                        if isinstance(tgt, ast.Name):
                            env.unbind(tgt.id)
                        elif isinstance(tgt, ast.Subscript):
                            _apply_subscript_assign(tgt, None, env, is_delete=True)
                        else:
                            for tn in _collect_target_names(tgt):
                                env.unbind(tn)

                elif isinstance(st, ast.Expr):
                    _audit_expr(st.value, env)

                elif isinstance(st, ast.Return):
                    _audit_expr(st.value, env)

                elif isinstance(st, ast.Assert):
                    _audit_expr(st.test, env)
                    _audit_expr(st.msg, env)

                elif isinstance(st, ast.Raise):
                    _audit_expr(st.exc, env)
                    _audit_expr(st.cause, env)

                elif isinstance(st, ast.If):
                    _audit_expr(st.test, env)
                    env_then = env.clone()
                    env_else = env.clone()
                    _audit_stmt_list(st.body, env_then)
                    _audit_stmt_list(st.orelse, env_else)
                    joined = _join_envs(env_then, env_else)
                    env.imm_seqs = joined.imm_seqs
                    env.list_cells = joined.list_cells
                    env.dict_cells = joined.dict_cells

                elif isinstance(st, (ast.For, ast.AsyncFor)):
                    _audit_expr(st.iter, env)
                    for dn in _collect_modified_or_mutated_names([st]):
                        env.invalidate_var_and_cell(dn)
                    _audit_stmt_list(st.body, env)
                    _audit_stmt_list(st.orelse, env)

                elif isinstance(st, ast.While):
                    for dn in _collect_modified_or_mutated_names([st]):
                        env.invalidate_var_and_cell(dn)
                    _audit_expr(st.test, env)
                    _audit_stmt_list(st.body, env)
                    _audit_stmt_list(st.orelse, env)

                elif isinstance(st, (ast.With, ast.AsyncWith)):
                    for item in st.items:
                        _audit_expr(item.context_expr, env)
                        if item.optional_vars is not None:
                            for tn in _collect_target_names(item.optional_vars):
                                env.unbind(tn)
                    _audit_stmt_list(st.body, env)

                elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                    for dn in _collect_modified_or_mutated_names([st]):
                        env.invalidate_var_and_cell(dn)
                    _audit_stmt_list(st.body, env)
                    for h in st.handlers:
                        _audit_expr(h.type, env)
                        _audit_stmt_list(h.body, env)
                    _audit_stmt_list(st.orelse, env)
                    _audit_stmt_list(st.finalbody, env)

                elif isinstance(st, ast.Match):
                    _audit_expr(st.subject, env)
                    branch_envs: list[_ScopeEnv] = []
                    has_wildcard = False
                    for c in st.cases:
                        b_env = env.clone()
                        for node_p in ast.walk(c.pattern):
                            if isinstance(node_p, ast.MatchAs) and node_p.name:
                                b_env.unbind(node_p.name)
                        if isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.guard is None:
                            has_wildcard = True
                        _audit_expr(c.guard, b_env)
                        _audit_stmt_list(c.body, b_env)
                        branch_envs.append(b_env)
                    if not has_wildcard:
                        branch_envs.append(env.clone())
                    acc = branch_envs[0]
                    for nxt in branch_envs[1:]:
                        acc = _join_envs(acc, nxt)
                    env.imm_seqs = acc.imm_seqs
                    env.list_cells = acc.list_cells
                    env.dict_cells = acc.dict_cells

                elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in st.decorator_list:
                        _audit_expr(dec, env)
                    for d_expr in (*st.args.defaults, *(x for x in st.args.kw_defaults if x is not None)):
                        _audit_expr(d_expr, env)
                    env.unbind(st.name)
                    for dn in _collect_modified_or_mutated_names(st.body):
                        if dn in env.list_cells:
                            env.list_cells[dn].items = None
                        if dn in env.dict_cells:
                            env.dict_cells[dn].keys = None
                    _audit_stmt_list(st.body, _ScopeEnv())

                elif isinstance(st, ast.ClassDef):
                    for dec in st.decorator_list:
                        _audit_expr(dec, env)
                    for b_expr in st.bases:
                        _audit_expr(b_expr, env)
                    for kw_c in st.keywords:
                        _audit_expr(kw_c.value, env)
                    env.unbind(st.name)
                    _audit_stmt_list(st.body, _ScopeEnv())

        _audit_stmt_list(tree.body, _ScopeEnv())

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


def _is_driver_file_executable(bin_p: pathlib.Path) -> tuple[bool, str]:
    if not bin_p.is_file():
        return False, "missing"
    if os.name != "nt":
        if not os.access(bin_p, os.X_OK):
            return False, "permission_denied_not_executable"
        return True, "posix_exec"
    suffix = bin_p.suffix.lower()
    if suffix in (".exe", ".com", ".bat", ".cmd"):
        if suffix in (".exe", ".com"):
            try:
                with bin_p.open("rb") as fh:
                    hdr = fh.read(2)
                if hdr != b"MZ":
                    return False, "invalid_pe_header"
            except OSError as exc:
                return False, f"unreadable:{exc}"
        return True, "win_native"
    try:
        with bin_p.open("rb") as fh:
            head = fh.read(128)
    except OSError as exc:
        return False, f"unreadable:{exc}"
    if head.startswith(b"#!"):
        return True, "shebang_script"
    if head.startswith(b"MZ"):
        return True, "win_pe_no_ext"
    return False, "exec_format_error"


def _is_weave_standalone_cli(bin_p: pathlib.Path) -> bool:
    if bin_p.stem.lower() != "weave":
        return False
    try:
        p_ver = subprocess.run([str(bin_p), "--version"], capture_output=True, text=True, timeout=10, check=False)
        if p_ver.returncode != 0 or not p_ver.stdout.strip().lower().startswith("weave "):
            return False
        p_land = subprocess.run([str(bin_p), "land", "--help"], capture_output=True, text=True, timeout=10, check=False)
        return p_land.returncode == 0 and "--certificate" in p_land.stdout
    except OSError:
        return False


def _matches_ast_driver_pattern(rel_posix: str) -> bool:
    leaf = rel_posix.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(leaf, pat) or fnmatch.fnmatchcase(rel_posix, pat) for pat in AST_DRIVER_PATTERNS)


@contextmanager
def _exclusive_lockfile(lock_path: pathlib.Path, timeout_s: float = 15.0) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+b")
    try:
        fh.seek(0)
        if lock_path.stat().st_size == 0:
            fh.write(b"0")
            fh.flush()
            fh.seek(0)
        deadline = time.monotonic() + timeout_s
        locked = False
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring merge attributes lock: {lock_path}")
                time.sleep(0.05)
        try:
            yield
        finally:
            if locked:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _run_weave_cli_3way_merge(
    weave_bin: pathlib.Path,
    base_p: pathlib.Path,
    ours_p: pathlib.Path,
    theirs_p: pathlib.Path,
    rel_path: str,
) -> tuple[int, str]:
    clean_parts = [seg for seg in rel_path.replace("\\", "/").split("/") if seg not in ("", ".", "..")]
    safe_rel = "/".join(clean_parts) or "merged_target.py"
    base_bytes = base_p.read_bytes()
    ours_bytes = ours_p.read_bytes()
    theirs_bytes = theirs_p.read_bytes()

    td_raw = tempfile.mkdtemp(prefix="smard_wv3_")
    td = pathlib.Path(td_raw)
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        def _g(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "-C", str(td), "-c", "core.autocrlf=false", *args],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=clean_env, check=check,
            )

        _g("init", "-q", "-b", "main")
        _g("config", "user.name", "SMARD Weave Stage")
        _g("config", "user.email", "weave@smard.local")

        target_f = td / safe_rel
        target_f.parent.mkdir(parents=True, exist_ok=True)
        target_f.write_bytes(base_bytes)
        _g("add", "-A")
        _g("commit", "-q", "--allow-empty", "-m", "base")

        _g("checkout", "-q", "-b", "theirs")
        target_f.write_bytes(theirs_bytes)
        _g("add", "-A")
        _g("commit", "-q", "--allow-empty", "-m", "theirs")

        _g("checkout", "-q", "main")
        target_f.write_bytes(ours_bytes)
        _g("add", "-A")
        _g("commit", "-q", "--allow-empty", "-m", "ours")

        _g("merge", "--no-commit", "--no-ff", "theirs", check=False)
        p_land = subprocess.run(
            [str(weave_bin), "land", "--json"],
            cwd=str(td), capture_output=True, text=True, encoding="utf-8", errors="replace", env=clean_env, check=False,
        )
        if p_land.returncode not in (0, 1):
            return 2, f"weave_land_rc={p_land.returncode}:{(p_land.stderr or p_land.stdout).strip()[:200]}"
        if p_land.returncode == 1:
            if target_f.is_file():
                ours_p.write_bytes(target_f.read_bytes())
            return 1, "weave_land_refused_conflict"

        p_chk = subprocess.run(
            [str(weave_bin), "check", "--ours", "main", "--theirs", "theirs"],
            cwd=str(td), capture_output=True, text=True, encoding="utf-8", errors="replace", env=clean_env, check=False,
        )
        if p_chk.returncode not in (0, 1):
            return 2, f"weave_check_rc={p_chk.returncode}:{p_chk.stderr.strip()[:200]}"
        if p_chk.returncode == 1:
            return 1, "weave_check_semantic_conflict"

        ours_p.write_bytes(target_f.read_bytes())
        return 0, "weave_cli_verified"
    finally:
        shutil.rmtree(td, onexc=lambda fn, p, _: (os.chmod(p, 0o600), fn(p)))


def _run_driver_shim_cli(argv: list[str]) -> int:
    """
    Internal deterministic merge-driver wrapper invoked by `git merge-tree`:
    argv: [receipt_jsonl, driver_kind, exec_mode, bin_path, %O, %A, %B, %L, %P, %S, %X, %Y]
    """
    receipt_p = pathlib.Path(argv[0])
    driver_kind = argv[1]
    exec_mode = argv[2]
    bin_p = pathlib.Path(argv[3])
    base_s, ours_s, theirs_s, marker_sz, rel_path = argv[4:9]
    s_lbl = argv[9] if len(argv) > 9 else "base"
    x_lbl = argv[10] if len(argv) > 10 else "ours"
    y_lbl = argv[11] if len(argv) > 11 else "theirs"

    def _record(rc: int, exec_err: bool, detail: str) -> int:
        rec = {"driver": driver_kind, "mode": exec_mode, "path": rel_path, "rc": rc, "exec_error": exec_err, "detail": detail}
        with receipt_p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return 2 if exec_err else rc

    ok_exec, exec_reason = _is_driver_file_executable(bin_p)
    if not ok_exec:
        return _record(126, True, f"non_executable:{exec_reason}")

    if driver_kind == "weave" and exec_mode == "weave_cli":
        rc_w, det_w = _run_weave_cli_3way_merge(
            bin_p, pathlib.Path(base_s), pathlib.Path(ours_s), pathlib.Path(theirs_s), rel_path
        )
        return _record(rc_w, rc_w not in (0, 1), det_w)

    if driver_kind == "mergiraf":
        drv_args = ["merge", "--git", base_s, ours_s, theirs_s, "-s", s_lbl, "-x", x_lbl, "-y", y_lbl, "-p", rel_path, "-l", marker_sz]
    else:
        drv_args = [base_s, ours_s, theirs_s, marker_sz, rel_path]

    shim_child_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_TRACE2")}
    if os.name == "nt" and exec_mode == "shebang_script":
        sh_exe = shutil.which("sh")
        if sh_exe is None:
            return _record(127, True, "missing_posix_sh_for_shebang_driver")
        cmd = [sh_exe, bin_p.as_posix(), *drv_args]
    else:
        cmd = [str(bin_p), *drv_args]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=shim_child_env, check=False)
    except OSError as exc:
        return _record(126, True, f"oserror:{type(exc).__name__}:{exc}")

    if proc.returncode in (0, 1):
        return _record(proc.returncode, False, "ok" if proc.returncode == 0 else "conflict")
    err_snip = (proc.stderr or proc.stdout).strip().splitlines()
    first_err = err_snip[0][:200] if err_snip else f"exit={proc.returncode}"
    return _record(proc.returncode, True, f"exit={proc.returncode}:{first_err}")


class SmardSemanticMergeQueue:
    """Deterministic speculative merge queue enforcing tree identity, proven driver invocation, and mandatory suites."""

    def __init__(
        self,
        repo_root: pathlib.Path,
        *,
        target_branch: str = "main",
        merge_driver: MergeDriverChoice = "ort",
        driver_binary: pathlib.Path | None = None,
        verify_commands: list[list[str]] | None = None,
        dry_run: bool = False,
        suite_timeout_s: float = 120.0,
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
        self.suite_timeout_s = suite_timeout_s

    def _git_bytes(self, *args: str, extra_config: list[str] | None = None, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
        cfg_args: list[str] = ["-c", "core.quotePath=false"]
        for c in extra_config or []:
            cfg_args.extend(["-c", c])
        env = {**os.environ, **(extra_env or {})} if extra_env else None
        return subprocess.run(
            ["git", "-C", str(self.repo_root), *cfg_args, *args],
            capture_output=True,
            env=env,
            check=False,
        )

    def _git_text(self, *args: str, extra_config: list[str] | None = None, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        cfg_args: list[str] = ["-c", "core.quotePath=false"]
        for c in extra_config or []:
            cfg_args.extend(["-c", c])
        env = {**os.environ, **(extra_env or {})} if extra_env else None
        return subprocess.run(
            ["git", "-C", str(self.repo_root), *cfg_args, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            check=False,
        )

    def _resolve_driver_binary(self) -> tuple[str, pathlib.Path | None, str]:
        """Return `(status_tag: 'OK'|'MISSING'|'EXEC_ERR', resolved_path, exec_mode_or_error)`."""
        if self.merge_driver == "ort":
            return "OK", None, "builtin_ort"
        bin_p = self.driver_binary
        if bin_p is None:
            names = ("weave-driver", "weave") if self.merge_driver == "weave" else ("mergiraf",)
            for nm in names:
                found = shutil.which(nm) or shutil.which(f"{nm}.exe")
                if found:
                    bin_p = pathlib.Path(found)
                    break
        if bin_p is None or not bin_p.exists():
            return "MISSING", None, f"ERR_MERGE_DRIVER_UNAVAILABLE:{self.merge_driver}"
        if not bin_p.is_file():
            return "EXEC_ERR", None, f"ERR_MERGE_DRIVER_EXEC:{self.merge_driver}:not_a_regular_file"

        resolved = bin_p.resolve()
        ok_exec, mode_or_err = _is_driver_file_executable(resolved)
        if not ok_exec:
            return "EXEC_ERR", None, f"ERR_MERGE_DRIVER_EXEC:{self.merge_driver}:{mode_or_err}"

        if self.merge_driver == "weave" and _is_weave_standalone_cli(resolved):
            return "OK", resolved, "weave_cli"
        return "OK", resolved, mode_or_err

    def _tree_regular_blobs(self, rev: str) -> dict[str, str]:
        p_ls = self._git_bytes("ls-tree", "-r", "-z", rev)
        if p_ls.returncode != 0:
            return {}
        blobs: dict[str, str] = {}
        for rec in p_ls.stdout.split(b"\x00"):
            if not rec:
                continue
            meta_b, path_b = rec.split(b"\t", 1)
            mode, _tp, oid = meta_b.decode("ascii").split()
            if mode in ("100644", "100755"):
                blobs[path_b.decode("utf-8", errors="replace")] = oid
        return blobs

    def _expected_3way_ast_overlap_paths(self, old_main: str, pr_tip: str) -> set[str]:
        """
        Compute AST-pattern paths modified to distinct blobs on BOTH branches relative to merge-base.
        """
        mbs_proc = self._git_text("merge-base", "--all", old_main, pr_tip)
        mbs = [line.strip() for line in mbs_proc.stdout.splitlines() if line.strip()] if mbs_proc.returncode == 0 else []
        if len(mbs) == 1:
            base_blobs = self._tree_regular_blobs(mbs[0])
        elif len(mbs) > 1:
            p_vmb = self._git_text("merge-tree", "--write-tree", mbs[0], mbs[1])
            base_blobs = self._tree_regular_blobs(p_vmb.stdout.splitlines()[0].strip()) if p_vmb.returncode == 0 else self._tree_regular_blobs(mbs[0])
        else:
            base_blobs = {}
        main_blobs = self._tree_regular_blobs(old_main)
        pr_blobs = self._tree_regular_blobs(pr_tip)

        overlaps: set[str] = set()
        for path in set(main_blobs) & set(pr_blobs):
            if not _matches_ast_driver_pattern(path):
                continue
            oid_m = main_blobs[path]
            oid_p = pr_blobs[path]
            if oid_m == oid_p:
                continue
            oid_b = base_blobs.get(path)
            if oid_b is None or (oid_m != oid_b and oid_p != oid_b):
                overlaps.add(path)
        return overlaps

    def _resolve_info_attributes_path(self) -> pathlib.Path | None:
        """Resolve `$GIT_COMMON_DIR/info/attributes` via `--git-path` so linked worktrees are honored."""
        p_attr = self._git_text("rev-parse", "--git-path", "info/attributes")
        if p_attr.returncode != 0 or not p_attr.stdout.strip():
            return None
        return (self.repo_root / p_attr.stdout.strip()).resolve()

    def process_pr(self, pr_ref: str) -> QueueDecision:
        target_ref = f"refs/heads/{self.target_branch}"
        p_old = self._git_text("rev-parse", "--verify", f"{target_ref}^{{commit}}")
        p_pr = self._git_text("rev-parse", "--verify", f"{pr_ref}^{{commit}}")
        if p_old.returncode != 0 or p_pr.returncode != 0:
            return QueueDecision("INVALID_REF", 2, "none", "", None, None, None, [], ["ERR_INVALID_GIT_REF"])
        old_main = p_old.stdout.strip().lower()
        pr_tip = p_pr.stdout.strip().lower()

        drv_status, drv_bin, drv_mode_or_err = self._resolve_driver_binary()
        if drv_status == "MISSING":
            return QueueDecision("DRIVER_MISSING", 12, "none", old_main, None, None, None, [], [drv_mode_or_err])
        if drv_status == "EXEC_ERR":
            return QueueDecision("DRIVER_EXEC_ERROR", 13, "none", old_main, None, None, None, [], [drv_mode_or_err])

        info_attr = self._resolve_info_attributes_path()
        if info_attr is None:
            return QueueDecision("DRIVER_EXEC_ERROR", 13, "none", old_main, None, None, None, [], ["ERR_GIT_INFO_ATTRIBUTES_PATH_FAILED"])

        expected_overlaps = self._expected_3way_ast_overlap_paths(old_main, pr_tip)

        shim_receipts: list[dict[str, object]] = []
        trace2_events: list[dict[str, object]] = []
        lock_file = info_attr.parent / "smard_attr.lock"

        with tempfile.TemporaryDirectory(prefix="smard_mq_drv_") as drv_td_raw:
            drv_td = pathlib.Path(drv_td_raw)
            receipt_file = drv_td / "driver_receipts.jsonl"
            trace2_file = drv_td / "git_trace2.jsonl"

            extra_cfg: list[str] = []
            if self.merge_driver in ("weave", "mergiraf") and drv_bin is not None:
                py_posix = pathlib.Path(sys.executable).resolve().as_posix()
                self_posix = pathlib.Path(__file__).resolve().as_posix()
                rec_posix = receipt_file.as_posix()
                bin_posix = drv_bin.as_posix()
                drv_cmd = (
                    f'"{py_posix}" -B "{self_posix}" --_smard-driver-shim '
                    f'"{rec_posix}" "{self.merge_driver}" "{drv_mode_or_err}" "{bin_posix}" '
                    f"%O %A %B %L %P %S %X %Y"
                )
                extra_cfg = [
                    f"merge.{self.merge_driver}.name=SMARD {self.merge_driver} AST driver",
                    f"merge.{self.merge_driver}.driver={drv_cmd}",
                ]

            with _exclusive_lockfile(lock_file):
                prev_attr = info_attr.read_bytes() if info_attr.exists() else None
                try:
                    attr_lines = ["* merge=text"]
                    if self.merge_driver in ("weave", "mergiraf"):
                        for pat in AST_DRIVER_PATTERNS:
                            attr_lines.append(f"{pat} merge={self.merge_driver}")
                    info_attr.write_text("\n".join(attr_lines) + "\n", encoding="utf-8", newline="\n")

                    p_mt = self._git_text(
                        "merge-tree", "--write-tree", "--messages", old_main, pr_tip,
                        extra_config=extra_cfg,
                        extra_env={"GIT_TRACE2_EVENT": str(trace2_file)},
                    )
                finally:
                    if prev_attr is None:
                        info_attr.unlink(missing_ok=True)
                    else:
                        info_attr.write_bytes(prev_attr)

            if receipt_file.is_file():
                for line in receipt_file.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        shim_receipts.append(json.loads(line))
            if trace2_file.is_file():
                for line in trace2_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    if '"child_start"' in line or '"child_exit"' in line:
                        try:
                            ev = json.loads(line)
                            if ev.get("event") in ("child_start", "child_exit"):
                                trace2_events.append(ev)
                        except json.JSONDecodeError:
                            continue

        if self.merge_driver in ("weave", "mergiraf"):
            exec_errs = [r for r in shim_receipts if r.get("exec_error") is True or r.get("rc") not in (0, 1)]
            if exec_errs:
                first = exec_errs[0]
                return QueueDecision(
                    "DRIVER_EXEC_ERROR",
                    13,
                    "none",
                    old_main,
                    None,
                    None,
                    None,
                    [],
                    [f"ERR_MERGE_DRIVER_EXEC:{self.merge_driver}:{first.get('path')}:{first.get('detail')}"],
                    driver_invoked=True,
                )

            t2_starts = [e for e in trace2_events if e.get("event") == "child_start" and "--_smard-driver-shim" in " ".join(str(x) for x in e.get("argv", []))]
            t2_start_ids = {e.get("child_id") for e in t2_starts}
            t2_exits = [e for e in trace2_events if e.get("event") == "child_exit" and e.get("child_id") in t2_start_ids]
            bad_t2 = [e for e in t2_exits if e.get("code") not in (0, 1)]
            if bad_t2 or len(t2_starts) != len(shim_receipts):
                code_info = bad_t2[0].get("code") if bad_t2 else "missing_shim_receipt"
                return QueueDecision(
                    "DRIVER_EXEC_ERROR",
                    13,
                    "none",
                    old_main,
                    None,
                    None,
                    None,
                    [],
                    [f"ERR_MERGE_DRIVER_EXEC:{self.merge_driver}:trace2={code_info}"],
                    driver_invoked=bool(t2_starts),
                )

        if p_mt.returncode != 0:
            drv_called = self.merge_driver != "ort" and len(shim_receipts) > 0
            conflict_drv = self.merge_driver if drv_called else "ort"
            return QueueDecision(
                "CONFLICT_STRUCTURAL",
                10,
                conflict_drv,
                old_main,
                None,
                None,
                None,
                driver_invoked=drv_called,
                effective_merge_mechanism=f"external_driver:{self.merge_driver}" if drv_called else "git_tree_ort",
            )

        proven_driver_used = "ort"
        drv_invoked = False
        drv_merged_paths: list[str] = []
        eff_mech = "git_tree_ort"
        if self.merge_driver in ("weave", "mergiraf"):
            clean_shim_paths = sorted({str(r.get("path")) for r in shim_receipts if r.get("rc") == 0})
            missing_overlaps = sorted(expected_overlaps - set(clean_shim_paths))
            if missing_overlaps:
                return QueueDecision(
                    "DRIVER_EXEC_ERROR",
                    13,
                    "none",
                    old_main,
                    None,
                    None,
                    None,
                    [],
                    [f"ERR_MERGE_DRIVER_FALLBACK_UNPROVEN:{self.merge_driver}:{','.join(missing_overlaps)}"],
                    driver_invoked=bool(shim_receipts),
                )
            if len(clean_shim_paths) > 0:
                proven_driver_used = self.merge_driver
                drv_invoked = True
                drv_merged_paths = clean_shim_paths
                eff_mech = f"external_driver:{self.merge_driver}"
            else:
                eff_mech = f"git_tree_ort_disjoint_no_3way_overlap(configured={self.merge_driver})"

        merged_tree_sha = p_mt.stdout.splitlines()[0].strip().lower()

        p_ls = self._git_bytes("ls-tree", "-r", "-z", merged_tree_sha)
        tree_paths: list[str] = []
        tree_modes_oids: dict[str, tuple[str, str]] = {}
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
            tree_modes_oids[rel_p] = (mode, oid)
            if mode in ("100644", "100755"):
                ext = pathlib.PurePosixPath(rel_p).suffix.lower()
                if ext in CODE_EXTS:
                    raw_b = self._git_bytes("cat-file", "blob", oid).stdout
                    if not (rel_p.rsplit("/", 1)[-1] == "__init__.py" and not raw_b.strip()):
                        has_nontrivial_code = True
                    if ext == ".py":
                        py_sources[rel_p] = raw_b.decode("utf-8-sig", errors="replace")

        has_gitmodules = ".gitmodules" in tree_modes_oids
        gitmodules_txt = ""
        if has_gitmodules:
            gm_oid = tree_modes_oids[".gitmodules"][1]
            gitmodules_txt = self._git_bytes("cat-file", "blob", gm_oid).stdout.decode("utf-8", errors="replace")

        for rel_p, (mode, oid) in sorted(tree_modes_oids.items()):
            if mode == "120000":
                raw_sym = self._git_bytes("cat-file", "blob", oid).stdout
                if any(b < 0x20 or b == 0x7F for b in raw_sym):
                    tree_viols.append(f"ERR_CONTROL_CHAR_IN_SYMLINK_TARGET:{rel_p}")
                    continue
                try:
                    t_str = raw_sym.decode("utf-8")
                except UnicodeDecodeError:
                    tree_viols.append(f"ERR_NON_UTF8_SYMLINK_TARGET:{rel_p}")
                    continue
                parent_parts = [s for s in rel_p.split("/")[:-1] if s]
                res_parts = list(parent_parts)
                escaped = False
                for seg in t_str.replace("\\", "/").split("/"):
                    if seg == "":
                        escaped = True
                        break
                    if seg == ".":
                        continue
                    if seg == "..":
                        if not res_parts:
                            escaped = True
                            break
                        res_parts.pop()
                    else:
                        if seg.startswith(" ") or seg.endswith((" ", ".")):
                            escaped = True
                        res_parts.append(seg)
                if escaped or not res_parts:
                    tree_viols.append(f"ERR_ESCAPING_OR_INVALID_SYMLINK_120000:{rel_p}->{t_str!r}")
                else:
                    target_rel = "/".join(res_parts)
                    if gk.is_protected_path_ntfs_safe(target_rel):
                        tree_viols.append(f"ERR_SYMLINK_120000_TARGETS_PROTECTED_ZONE:{rel_p}->{target_rel}")
            elif mode == "160000":
                if not has_gitmodules or f"path = {rel_p}" not in gitmodules_txt:
                    tree_viols.append(f"ERR_ORPHAN_GITLINK_160000:{rel_p}")
                if "ext::" in gitmodules_txt or "url = -" in gitmodules_txt or "url = ../" in gitmodules_txt:
                    tree_viols.append(f"ERR_UNSAFE_GITMODULES_URL:{rel_p}")

        for a, b in detect_ntfs_tree_collisions(tree_paths):
            tree_viols.append(f"ERR_NTFS_TREE_COLLISION:{a}_vs_{b}")
        if tree_viols:
            return QueueDecision(
                "TREE_VIOLATION", 14, proven_driver_used, old_main, None, merged_tree_sha, None, [], tree_viols,
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

        sem_viols = audit_merged_python_ast_signatures(py_sources)
        if sem_viols:
            return QueueDecision(
                "SEMANTIC_AST_SKEW", 15, proven_driver_used, old_main, None, merged_tree_sha, None, sem_viols, [],
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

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
                "-m", f"Merge {pr_ref} via SMARD deterministic queue ({proven_driver_used})",
            ],
            capture_output=True, text=True, encoding="utf-8", env=env_commit, check=False,
        )
        if p_ct.returncode != 0:
            return QueueDecision(
                "COMMIT_TREE_ERROR", 16, proven_driver_used, old_main, None, merged_tree_sha, None, [], ["ERR_COMMIT_TREE"],
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )
        candidate_commit = p_ct.stdout.strip().lower()

        if not self.verify_commands:
            return QueueDecision(
                "DRY_RUN_UNVERIFIED_RUNTIME",
                0,
                proven_driver_used,
                old_main,
                candidate_commit,
                merged_tree_sha,
                None,
                driver_invoked=drv_invoked,
                driver_merged_paths=drv_merged_paths,
                effective_merge_mechanism=eff_mech,
            )

        suite_rc = 0
        with tempfile.TemporaryDirectory(prefix="smard_mq_eval_") as td:
            wt_dir = pathlib.Path(td) / "cand"
            p_wt = self._git_text("worktree", "add", "--detach", str(wt_dir), candidate_commit)
            if p_wt.returncode != 0:
                return QueueDecision(
                    "MATERIALIZE_ERROR", 17, proven_driver_used, old_main, candidate_commit, merged_tree_sha, None,
                    driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
                )
            try:
                for cmd in self.verify_commands:
                    try:
                        proc = subprocess.run(
                            cmd,
                            cwd=str(wt_dir),
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=self.suite_timeout_s,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        return QueueDecision(
                            "SUITE_EXEC_ERROR",
                            127,
                            proven_driver_used,
                            old_main,
                            candidate_commit,
                            merged_tree_sha,
                            127,
                            [],
                            [f"ERR_VERIFY_COMMAND_EXEC:{type(exc).__name__}:{exc}"],
                            driver_invoked=drv_invoked,
                            driver_merged_paths=drv_merged_paths,
                            effective_merge_mechanism=eff_mech,
                        )
                    if proc.returncode == 5 and not has_nontrivial_code and "pytest" in " ".join(cmd):
                        continue
                    if proc.returncode != 0:
                        suite_rc = proc.returncode
                        break
            finally:
                self._git_text("worktree", "remove", "--force", str(wt_dir))

        if suite_rc != 0:
            return QueueDecision(
                "FAILED_VERIFICATION", suite_rc, proven_driver_used, old_main, candidate_commit, merged_tree_sha, suite_rc,
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

        if self.dry_run:
            return QueueDecision(
                "DRY_RUN_VERIFIED", 0, proven_driver_used, old_main, candidate_commit, merged_tree_sha, 0,
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

        p_head_sym = self._git_text("symbolic-ref", "-q", "HEAD")
        on_target_branch = (p_head_sym.returncode == 0 and p_head_sym.stdout.strip() == target_ref)

        p_cas = self._git_text("update-ref", target_ref, candidate_commit, old_main)
        if p_cas.returncode != 0:
            return QueueDecision(
                "CAS_RACE_REJECTED", 18, proven_driver_used, old_main, candidate_commit, merged_tree_sha, 0, [], ["ERR_MAIN_MOVED_DURING_EVAL"],
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

        if on_target_branch:
            p_sync = self._git_text("read-tree", "-m", "-u", old_main, candidate_commit)
            if p_sync.returncode != 0:
                self._git_text("update-ref", target_ref, old_main, candidate_commit)
                return QueueDecision(
                    "WORKTREE_SYNC_CONFLICT", 17, proven_driver_used, old_main, None, merged_tree_sha, 0,
                    driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
                )

        p_post_tree = self._git_text("rev-parse", "--verify", f"{target_ref}^{{tree}}")
        if p_post_tree.returncode != 0 or p_post_tree.stdout.strip().lower() != merged_tree_sha:
            self._git_text("update-ref", target_ref, old_main, candidate_commit)
            return QueueDecision(
                "POST_PROMOTE_TREE_MISMATCH", 19, proven_driver_used, old_main, None, merged_tree_sha, 0,
                driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
            )

        return QueueDecision(
            "PROMOTED", 0, proven_driver_used, old_main, candidate_commit, merged_tree_sha, 0,
            driver_invoked=drv_invoked, driver_merged_paths=drv_merged_paths, effective_merge_mechanism=eff_mech,
        )


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--_smard-driver-shim":
        sys.exit(_run_driver_shim_cli(sys.argv[2:]))
