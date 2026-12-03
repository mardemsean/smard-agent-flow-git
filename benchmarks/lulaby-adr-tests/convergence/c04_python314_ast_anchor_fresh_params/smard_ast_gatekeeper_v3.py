#!/usr/bin/env python3
"""
Candidate v3 Hardened Python 3.14 AST Gatekeeper (Conv04 — c04_python314_ast_anchor_fresh_params).

Drop-in remediation candidate for:
- `protocol/smard_gatekeeper.py::scan_python_ast_violations`
- `protocol/smard_gatekeeper.py::canonical_python_function_ast_sha256`

Eliminates all 5 residual Wave-2 `a04` gaps remaining in `protocol/smard_gatekeeper.py` v2 AND
all fresh Python 3.14 convergence gaps uncovered by Conv04:
  1. `globals()` / `locals()` / `vars()` / `sys._getframe()` / `.__globals__` / `.__builtins__`
     reflection and namespace subscripting (`scan_fn_14` + fresh frame/vars vectors).
  2. `_resolve_relative_module` off-by-one boundary (`ascend >= len(pkg_parts)` matching CPython
     `importlib._bootstrap._resolve_name`, closing `scan_fn_34`).
  3. Receiver-aware `getattr(..., 'import_module', None)` capability probing (closing `scan_fp_13`).
  4. `sys.modules[...]` / `.get()` / `.pop()` / `.setdefault()` layer & dynamic smuggling guard
     while preserving legitimate `sys.modules[__name__]` and safe stdlib/same-layer lookups.
  5. `ctypes` native/C-API bypass guard (`pythonapi`, `PyDLL`, `CDLL`, `WinDLL`, `OleDLL`,
     `cdll`, `windll`, `oledll`, `pydll`, `LibraryLoader`, `PYFUNCTYPE`) while preserving pure
     `ctypes.Structure` / `BigEndianStructure` / `LittleEndianStructure` / `Union` / scalar types.
  6. Dotted `import importlib.metadata` / `import importlib.resources` top-level binding fix
     (`alias.name.split(".", 1)[0]` binds top-level package, not leaf submodule!).
  7. Lexical scope-stack tracking for nested `def compile`/`eval`/`exec`, `AnnAssign`, tuple
     unpacking, `match`/`case` `MatchAs`, `IfExp`, `Subscript`, `functools.partial`, `code`, and
     unshadowed bare dangerous builtin references.
  8. Positional `package` argument support in `importlib.import_module('.entities', 'src.domain')`.
  9. Precision `operator.attrgetter` / `operator.methodcaller` / `operator.call` filtering so
     benign DTO sorting/mapping has zero FP while reflection gadgets remain blocked.
 10. `canonical_python_function_ast_sha256_v3`: fail-closed unqualified ambiguity check across
     all scopes (`hash_fn_09` + explicit `<module>.sym`), standalone `Ellipsis` (`...`) stub
     normalization (`hash_fp_08` + `Outer.Middle.Inner`), Sphinx docstrings on `TypeAlias`, and
     strict descriptor/singledispatch family validation blocking duplicate `@staticmethod` attacks.

100% self-contained pure Python 3.14 stdlib (`ast`, `hashlib`).
"""

from __future__ import annotations

import ast
import hashlib
from typing import Any

_DANGEROUS_BUILTINS: frozenset[str] = frozenset({"__import__", "eval", "exec", "compile"})

_DANGEROUS_MODULES: frozenset[str] = frozenset({
    "builtins",
    "importlib",
    "importlib.util",
    "importlib.machinery",
    "importlib._bootstrap",
    "importlib._bootstrap_external",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "_imp",
    "pkgutil",
    "pydoc",
    "runpy",
    "operator",
    "zipimport",
    "code",
})

_ALWAYS_FORBIDDEN_REFLECTION_ATTRS: frozenset[str] = frozenset({
    "__import__",
    "__builtins__",
    "__subclasses__",
    "__globals__",
    "__loader__",
    "__spec__",
    "spec_from_file_location",
    "pythonapi",
    "f_builtins",
})

_DANGEROUS_MODULE_ATTRS: frozenset[str] = frozenset({
    "import_module",
    "__import__",
    "eval",
    "exec",
    "compile",
    "getattr",
    "locate",
    "resolve_name",
    "run_module",
    "run_path",
    "spec_from_file_location",
    "spec_from_loader",
    "SourceFileLoader",
    "ExtensionFileLoader",
    "SourcelessFileLoader",
    "LoadLibrary",
    "CDLL",
    "WinDLL",
    "OleDLL",
    "PyDLL",
    "cdll",
    "windll",
    "oledll",
    "pydll",
    "pythonapi",
    "LibraryLoader",
    "PYFUNCTYPE",
    "_getframe",
    "currentframe",
    "InteractiveInterpreter",
    "InteractiveConsole",
    "compile_command",
    "zipimporter",
})

_DANGEROUS_CTYPES_ATTRS: frozenset[str] = frozenset({
    "pythonapi",
    "PyDLL",
    "pydll",
    "CDLL",
    "cdll",
    "WinDLL",
    "windll",
    "OleDLL",
    "oledll",
    "LibraryLoader",
    "PYFUNCTYPE",
})

_SAFE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"keys"})
_SENSITIVE_SYS_MODULES_METHODS: frozenset[str] = frozenset({"get", "pop", "setdefault"})

_DANGEROUS_SYS_MODULES_TARGETS: frozenset[str] = frozenset({
    "builtins",
    "importlib",
    "_imp",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "ctypes",
    "code",
    "zipimport",
    "marshal",
    "runpy",
    "pkgutil",
    "pydoc",
})

_LOW_LEVEL_LOADERS_FULL: frozenset[str] = frozenset({
    "importlib.util.spec_from_file_location",
    "importlib.util.spec_from_loader",
    "importlib.util.module_from_spec",
    "importlib.machinery.SourceFileLoader",
    "importlib.machinery.ExtensionFileLoader",
    "importlib.machinery.SourcelessFileLoader",
    "pkgutil.resolve_name",
    "pydoc.locate",
    "runpy.run_module",
    "runpy.run_path",
    "zipimport.zipimporter",
    "code.InteractiveInterpreter",
    "code.InteractiveConsole",
    "code.compile_command",
    "sys._getframe",
    "inspect.currentframe",
    "_imp.create_builtin",
    "_imp.create_dynamic",
})

_NAMESPACE_CALLS: frozenset[str] = frozenset({"globals", "locals"})
_SENSITIVE_NAMESPACE_KEYS: frozenset[str] = frozenset({
    "__builtins__",
    "__import__",
    "eval",
    "exec",
    "compile",
    "importlib",
    "getattr",
    "ctypes",
})


# ---------------------------------------------------------------------------
# Part 1: Canonical AST SHA-256 Anchor Engine (v3)
# ---------------------------------------------------------------------------


def _is_typing_overload_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name) and dec.id == "overload":
        return True
    if isinstance(dec, ast.Attribute) and dec.attr == "overload":
        return True
    return False


def _is_ellipsis_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _clean_symbol_body_for_hash_v3(body: list[ast.stmt], is_class: bool = False) -> list[ast.stmt]:
    """
    Strip leading docstrings, Sphinx attribute docstrings (including on PEP 695 TypeAlias),
    redundant `pass` statements, and standalone `...` (`Ellipsis`) Protocol/ABC stubs while
    strictly preserving semantic statements like `return ...` or `x = ...`.
    """
    out: list[ast.stmt] = []
    for idx, stmt in enumerate(body):
        if idx == 0 and _is_docstring_stmt(stmt):
            continue
        if (
            is_class
            and idx > 0
            and _is_docstring_stmt(stmt)
            and isinstance(body[idx - 1], (ast.AnnAssign, ast.Assign, ast.TypeAlias))
        ):
            continue
        if isinstance(stmt, ast.Pass) or _is_ellipsis_stmt(stmt):
            continue
        out.append(stmt)
    return out if out else [ast.Pass()]


def _decorator_role(dec: ast.expr, sym_leaf: str) -> str | None:
    """Classify legitimate multi-definition descriptor or singledispatch decorators."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        if target.id in {"property", "cached_property"}:
            return "property_getter"
        if target.id in {"singledispatch", "singledispatchmethod"}:
            return "singledispatch_root"
    elif isinstance(target, ast.Attribute):
        if target.attr in {"property", "cached_property"}:
            return "property_getter"
        if target.attr in {"singledispatch", "singledispatchmethod"}:
            return "singledispatch_root"
        if isinstance(target.value, ast.Name) and target.value.id == sym_leaf:
            if target.attr in {"getter", "setter", "deleter"}:
                return f"property_{target.attr}"
            if target.attr == "register":
                return "singledispatch_register"
    return None


def _is_legitimate_multi_def_family(nodes: list[ast.AST], sym_leaf: str) -> bool:
    """
    Allow multiple same-scope definitions ONLY for valid Python property descriptor families
    (@property + @x.setter/@x.deleter/@x.getter, at most one of each role) or
    @singledispatch / @singledispatchmethod + @x.register(...) families.
    Rejects duplicate @staticmethod / @classmethod / undecorated shadowing attacks.
    """
    if not all(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in nodes):
        return False

    roles: list[str] = []
    for n in nodes:
        assert isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        node_roles = [r for d in n.decorator_list if (r := _decorator_role(d, sym_leaf)) is not None]
        if not node_roles:
            return False
        roles.append(node_roles[0])

    if all(r.startswith("property_") for r in roles):
        # At most one getter, one setter, one deleter
        return "property_getter" in roles and len(set(roles)) == len(roles)

    if all(r.startswith("singledispatch_") for r in roles):
        return roles.count("singledispatch_root") == 1

    return False


class _QualnameCollectorV3(ast.NodeVisitor):
    def __init__(self) -> None:
        self.scope: list[str] = []
        self.symbols: dict[str, list[ast.AST]] = {}

    def _record(self, name: str, node: ast.AST) -> None:
        qual = ".".join([*self.scope, name])
        self.symbols.setdefault(qual, []).append(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._record(node.name, node)
        self.scope.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope.pop()

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        self._record(node.name.id, node)


def _lookup_symbol_nodes(collector: _QualnameCollectorV3, func_name: str) -> tuple[str, list[ast.AST]]:
    """
    Scope-aware fail-closed lookup:
    - Explicit `<module>.name` matches top-level symbol `name` unambiguously.
    - Qualified `Outer.Middle.Inner.method` matches exact lexical qualname.
    - Unqualified `name` checks ALL leaf hits across scopes and raises `KeyError` if >1 exist,
      preventing top-level vs class-method depth-inversion masking (`hash_fn_09`).
    """
    if func_name.startswith("<module>."):
        top_key = func_name[len("<module>.") :]
        matches = collector.symbols.get(top_key)
        if not matches:
            raise KeyError(f"Module-level symbol '{func_name}' not found in Python AST")
        return top_key, matches

    if "." in func_name:
        matches = collector.symbols.get(func_name)
        if not matches:
            raise KeyError(f"Qualified symbol '{func_name}' not found in Python AST")
        return func_name, matches

    leaf_hits = [
        (q, nodes)
        for q, nodes in collector.symbols.items()
        if q.rsplit(".", 1)[-1] == func_name
    ]
    if len(leaf_hits) == 1:
        return leaf_hits[0]
    if len(leaf_hits) > 1:
        raise KeyError(
            f"Ambiguous unqualified symbol '{func_name}': matches {[q for q, _ in leaf_hits]}"
        )
    raise KeyError(f"Symbol '{func_name}' not found in Python AST")


def canonical_python_function_ast_sha256_v3(source: str, func_name: str) -> str:
    """
    Hardened Python 3.14 canonical AST SHA-256 anchor:
    - Supports qualified nested names (`Outer.Middle.Inner.verify`), explicit `<module>.sym`,
      and PEP 695 `type Alias[T] = ...` (module-level and class-nested);
    - Fails closed on ANY unqualified multi-scope collision (closing `hash_fn_09`);
    - Filters `@typing.overload` stubs when concrete implementation exists;
    - Allows valid `@property` / `@singledispatch` families while rejecting duplicate
      undecorated OR duplicate `@staticmethod`/`@classmethod` shadowing attacks;
    - Normalizes docstrings, Sphinx attribute/TypeAlias docstrings, `pass`, and standalone
      `...` (`Ellipsis`) stubs (closing `hash_fp_08` while preserving `return ...`).
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    collector = _QualnameCollectorV3()
    collector.visit(tree)

    resolved_qual, matches = _lookup_symbol_nodes(collector, func_name)
    sym_leaf = resolved_qual.rsplit(".", 1)[-1]

    non_overload = [
        n
        for n in matches
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    effective = non_overload if non_overload else matches

    if len(effective) > 1 and not _is_legitimate_multi_def_family(effective, sym_leaf):
        raise ValueError(
            f"ERR_SHADOWED_DUPLICATE_SYMBOL: Multiple definitions of '{func_name}' in same scope"
        )

    # Re-parse clean copy before mutating bodies
    tree_copy = ast.parse(clean_src)
    copy_collector = _QualnameCollectorV3()
    copy_collector.visit(tree_copy)
    _, copy_matches = _lookup_symbol_nodes(copy_collector, func_name)
    non_ov_copy = [
        n
        for n in copy_matches
        if not (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(_is_typing_overload_decorator(d) for d in n.decorator_list)
        )
    ]
    final_nodes = non_ov_copy if non_ov_copy else copy_matches

    parts_dump: list[str] = []
    for n in final_nodes:
        for sub in ast.walk(n):
            if isinstance(sub, ast.ClassDef):
                sub.body = _clean_symbol_body_for_hash_v3(sub.body, is_class=True)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sub.body = _clean_symbol_body_for_hash_v3(sub.body, is_class=False)
        parts_dump.append(ast.dump(n, include_attributes=False))

    return hashlib.sha256("\n---\n".join(parts_dump).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Part 2: Scope-Aware Static Layer & Dynamic-Evasion Scanner (v3)
# ---------------------------------------------------------------------------


def _matches_forbidden_prefix(candidate: str, forbidden: tuple[str, ...]) -> bool:
    return any(candidate == bad or candidate.startswith(bad + ".") for bad in forbidden)


def _resolve_relative_module_v3(
    current_module: str,
    level: int,
    mod: str | None,
    is_package_init: bool = False,
) -> tuple[str, bool]:
    """
    Resolve Python relative import matching CPython `importlib._bootstrap._resolve_name`:
    `ascend >= len(pkg_parts)` escapes the top-level package (closing v2 off-by-one bug).
    """
    if level <= 0:
        return (mod or ""), False
    parts = [p for p in current_module.split(".") if p]
    pkg_parts = parts if is_package_init else parts[:-1]
    ascend = level - 1
    if ascend >= len(pkg_parts):
        return (mod or ""), True
    base = pkg_parts[: len(pkg_parts) - ascend]
    if mod:
        base.append(mod)
    return ".".join(base), False


def _extract_str_arg(call_node: ast.Call, pos: int, kw_names: tuple[str, ...]) -> tuple[bool, str]:
    if any(isinstance(a, ast.Starred) for a in call_node.args) or any(k.arg is None for k in call_node.keywords):
        return False, ""
    if len(call_node.args) > pos:
        arg = call_node.args[pos]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return True, arg.value
        return False, ""
    for kw in call_node.keywords:
        if kw.arg in kw_names:
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return True, kw.value.value
            return False, ""
    return False, ""


class _ScopeFrame:
    __slots__ = (
        "safe_defs",
        "module_aliases",
        "dangerous_aliases",
        "sys_modules_aliases",
        "builtins_dict_aliases",
        "is_module",
    )

    def __init__(self, *, is_module: bool = False) -> None:
        self.safe_defs: set[str] = set()
        self.module_aliases: dict[str, str] = {}
        self.dangerous_aliases: dict[str, str] = {}
        self.sys_modules_aliases: set[str] = set()
        self.builtins_dict_aliases: set[str] = set()
        self.is_module = is_module


class _PythonAstSecurityVisitorV3(ast.NodeVisitor):
    """Lexical scope-aware Python 3.14 static layer & dynamic-evasion analyzer."""

    def __init__(
        self,
        module_name: str,
        norm_mod_name: str,
        is_package_init: bool,
        forbidden_layer_prefixes: tuple[str, ...],
        allow_dynamic_imports: bool,
    ) -> None:
        self.module_name = module_name
        self.norm_mod_name = norm_mod_name
        self.is_package_init = is_package_init
        self.forbidden = forbidden_layer_prefixes
        self.allow_dynamic = allow_dynamic_imports
        self.layer_errors: list[str] = []
        self.dynamic_errors: list[str] = []
        self.scopes: list[_ScopeFrame] = [_ScopeFrame(is_module=True)]
        self._module_top_defs: dict[str, int] = {}
        self._imported_importlib: bool = False
        self._safe_call_arg_node_ids: set[int] = set()

    # -- Scope resolution helpers ------------------------------------------

    @property
    def cur(self) -> _ScopeFrame:
        return self.scopes[-1]

    def _is_safe_def(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.dangerous_aliases:
                return False
            if name in frame.safe_defs:
                return True
        if len(self.scopes) > 1 and name in self._module_top_defs:
            return True
        return False

    def _get_dangerous_alias(self, name: str) -> str | None:
        for frame in reversed(self.scopes):
            if name in frame.dangerous_aliases:
                return frame.dangerous_aliases[name]
            if name in frame.safe_defs:
                return None
        return None

    def _get_module_alias(self, name: str) -> str | None:
        for frame in reversed(self.scopes):
            if name in frame.module_aliases:
                return frame.module_aliases[name]
        return None

    def _is_sys_modules_alias(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.sys_modules_aliases:
                return True
        return False

    def _is_builtins_dict_alias(self, name: str) -> bool:
        for frame in reversed(self.scopes):
            if name in frame.builtins_dict_aliases:
                return True
        return False

    def _resolve_attr_chain(self, expr: ast.expr) -> tuple[str, str]:
        """Return (resolved_root_module, full_dotted_path) for an Attribute/Name chain."""
        parts: list[str] = []
        curr: ast.expr = expr
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if not isinstance(curr, ast.Name):
            return "", ""
        root_id = curr.id
        resolved_root = self._get_module_alias(root_id)
        if resolved_root is None:
            mapped = self._get_dangerous_alias(root_id)
            if mapped is not None:
                parts.reverse()
                full_path = ".".join([mapped, *parts]) if parts else mapped
                return mapped.split(".", 1)[0], full_path
            if root_id in {"builtins", "__builtins__"}:
                resolved_root = root_id
            else:
                return "", ""
        parts.reverse()
        full_path = ".".join([resolved_root, *parts]) if parts else resolved_root
        return resolved_root, full_path

    def _is_sys_modules_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return self._is_sys_modules_alias(expr.id)
        if isinstance(expr, ast.Attribute) and expr.attr == "modules":
            _, full = self._resolve_attr_chain(expr)
            return full == "sys.modules"
        return False

    def _is_builtins_or_dangerous_dict_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id == "__builtins__" or self._is_builtins_dict_alias(expr.id)
        if isinstance(expr, ast.Attribute) and expr.attr == "__dict__":
            root, full = self._resolve_attr_chain(expr.value)
            return root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "vars":
            if len(expr.args) == 1:
                root, full = self._resolve_attr_chain(expr.args[0])
                if root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES:
                    return True
        return False

    def _is_namespace_dict_call(self, expr: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in _NAMESPACE_CALLS
            and not self._is_safe_def(expr.func.id)
        )

    def _is_module_receiver(self, expr: ast.expr) -> tuple[bool, str]:
        """Return (is_known_module_expr, resolved_module_name)."""
        if isinstance(expr, ast.Name):
            if expr.id in {"builtins", "__builtins__"}:
                return True, expr.id
            mod = self._get_module_alias(expr.id)
            if mod is not None:
                return True, mod
            return False, ""
        if isinstance(expr, ast.Attribute):
            root, full = self._resolve_attr_chain(expr)
            if root:
                return True, full
        if isinstance(expr, ast.Subscript) and self._is_sys_modules_expr(expr.value):
            return True, "sys.modules"
        return False, ""

    def _bind_from_value(self, target_name: str, value: ast.expr) -> None:
        """Propagate module, dangerous-builtin, sys.modules, and builtins-dict aliases."""
        if isinstance(value, ast.Name):
            if value.id in _DANGEROUS_BUILTINS and not self._is_safe_def(value.id):
                self.cur.dangerous_aliases[target_name] = value.id
                return
            if value.id == "getattr" and not self._is_safe_def("getattr"):
                self.cur.dangerous_aliases[target_name] = "builtins.getattr"
                return
            mapped = self._get_dangerous_alias(value.id)
            if mapped:
                self.cur.dangerous_aliases[target_name] = mapped
                return
            mod = self._get_module_alias(value.id)
            if mod is not None:
                self.cur.module_aliases[target_name] = mod
                return
            if self._is_sys_modules_alias(value.id):
                self.cur.sys_modules_aliases.add(target_name)
                return
            if value.id == "__builtins__" or self._is_builtins_dict_alias(value.id):
                self.cur.builtins_dict_aliases.add(target_name)
                return
        elif isinstance(value, ast.Attribute):
            if self._is_sys_modules_expr(value):
                self.cur.sys_modules_aliases.add(target_name)
                return
            if self._is_builtins_or_dangerous_dict_expr(value):
                self.cur.builtins_dict_aliases.add(target_name)
                return
            root, full = self._resolve_attr_chain(value)
            if root in _DANGEROUS_MODULES or full in _DANGEROUS_MODULES or (
                root == "ctypes" and value.attr in _DANGEROUS_CTYPES_ATTRS
            ):
                self.cur.dangerous_aliases[target_name] = full
                return
        elif self._is_builtins_or_dangerous_dict_expr(value):
            self.cur.builtins_dict_aliases.add(target_name)
            return

        # Safe rebinding shadows dangerous builtin locally (e.g. `compile = get_compiler()`)
        if target_name in _DANGEROUS_BUILTINS:
            self.cur.safe_defs.add(target_name)

    def _bind_assignment_target(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self._bind_from_value(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for t_el, v_el in zip(target.elts, value.elts):
                self._bind_assignment_target(t_el, v_el)

    # -- Dynamic check helpers ---------------------------------------------

    def _check_sys_modules_key(self, key_node: ast.expr, lineno: int, label: str) -> None:
        if self.allow_dynamic:
            return
        if isinstance(key_node, ast.Name) and key_node.id == "__name__":
            return
        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
            mod_key = key_node.value
            if _matches_forbidden_prefix(mod_key, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{lineno} {label} accesses forbidden layer '{mod_key}'"
                )
            elif (
                mod_key in _DANGEROUS_SYS_MODULES_TARGETS
                or mod_key.startswith(("importlib.", "_frozen_importlib"))
            ):
                self.dynamic_errors.append(
                    f"{self.module_name}:{lineno} {label} accesses restricted module '{mod_key}'"
                )
            return
        self.dynamic_errors.append(
            f"{self.module_name}:{lineno} dynamic non-literal {label} lookup"
        )

    def _check_import_module_call(self, call_node: ast.Call, label: str) -> None:
        ok_lit, target_mod = _extract_str_arg(call_node, 0, ("name",))
        if not ok_lit:
            self.dynamic_errors.append(f"{self.module_name}:{call_node.lineno} non-literal {label}()")
            return
        if target_mod.startswith("."):
            ok_pkg, pkg_val = _extract_str_arg(call_node, 1, ("package",))
            if ok_pkg and pkg_val:
                lvl = len(target_mod) - len(target_mod.lstrip("."))
                rem = target_mod.lstrip(".")
                res, esc = _resolve_relative_module_v3(pkg_val, lvl, rem or None, is_package_init=True)
                if esc or _matches_forbidden_prefix(res, self.forbidden):
                    self.layer_errors.append(
                        f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}', '{pkg_val}') violates layer"
                    )
            else:
                self.dynamic_errors.append(
                    f"{self.module_name}:{call_node.lineno} relative {label}('{target_mod}') without literal package"
                )
            return
        if _matches_forbidden_prefix(target_mod, self.forbidden):
            self.layer_errors.append(
                f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') violates layer"
            )
        elif target_mod in _DANGEROUS_SYS_MODULES_TARGETS or target_mod.startswith(("importlib.", "_frozen_importlib")):
            self.dynamic_errors.append(
                f"{self.module_name}:{call_node.lineno} dynamic {label}('{target_mod}') loads restricted module"
            )

    def _check_getattr_call(self, node: ast.Call, outer_call: ast.Call | None = None) -> None:
        recv_is_mod, base_m = (
            self._is_module_receiver(node.args[0]) if len(node.args) >= 1 else (False, "")
        )
        ok_attr, attr_val = _extract_str_arg(node, 1, ())

        if not ok_attr:
            if recv_is_mod or any(isinstance(a, ast.Starred) for a in node.args):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} non-literal getattr() on module/starred"
                )
            return

        if attr_val in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS:
            self.dynamic_errors.append(
                f"{self.module_name}:{node.lineno} getattr() reflection on '{attr_val}'"
            )
            return

        if recv_is_mod:
            if attr_val in _DANGEROUS_MODULE_ATTRS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} getattr() on module '{base_m}' for '{attr_val}'"
                )
                return
            cand_m = f"{base_m}.{attr_val}".strip(".")
            if _matches_forbidden_prefix(cand_m, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{node.lineno} getattr() accesses forbidden submodule '{cand_m}'"
                )
            return

        # Non-module receiver: allow benign capability checks like `getattr(course_importer, 'import_module', None)`
        # Block only if immediately invoked as a loader targeting a forbidden layer or with importlib imported.
        if attr_val == "import_module" and outer_call is not None:
            ok_arg0, arg0_val = _extract_str_arg(outer_call, 0, ("name",))
            if (ok_arg0 and _matches_forbidden_prefix(arg0_val, self.forbidden)) or self._imported_importlib:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} invoked getattr(..., 'import_module')()"
                )

    def _check_operator_call(
        self,
        attr: str,
        node: ast.Call,
        full_call: str,
        outer_call: ast.Call | None = None,
    ) -> None:
        if attr == "attrgetter":
            if outer_call is not None and outer_call.args:
                recv_is_mod, _ = self._is_module_receiver(outer_call.args[0])
                if recv_is_mod:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()' on module"
                    )
                    return
            for arg in node.args:
                if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} non-literal '{full_call}()'"
                    )
                    return
                for seg in arg.value.split("."):
                    if seg in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS or seg in _DANGEROUS_MODULE_ATTRS:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} reflection via '{full_call}({arg.value!r})'"
                        )
                        return
        elif attr == "methodcaller":
            if outer_call is not None and outer_call.args:
                recv_is_mod, _ = self._is_module_receiver(outer_call.args[0])
                if recv_is_mod:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()' on module"
                    )
                    return
            ok_m, m_name = _extract_str_arg(node, 0, ())
            if not ok_m or m_name in _ALWAYS_FORBIDDEN_REFLECTION_ATTRS or m_name in _DANGEROUS_MODULE_ATTRS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} reflection via '{full_call}()'"
                )
        elif attr == "call":
            if not node.args:
                return
            first = node.args[0]
            if isinstance(first, ast.Name):
                if (
                    (first.id in _DANGEROUS_BUILTINS and not self._is_safe_def(first.id))
                    or first.id == "getattr"
                    or self._get_dangerous_alias(first.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}({first.id})'"
                    )
            elif isinstance(first, ast.Attribute):
                root, full = self._resolve_attr_chain(first)
                if root in _DANGEROUS_MODULES or full in _LOW_LEVEL_LOADERS_FULL or first.attr in _DANGEROUS_MODULE_ATTRS:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} reflection via '{full_call}()'"
                    )

    # -- AST Node Visitors -------------------------------------------------

    def visit_Module(self, node: ast.Module) -> None:
        # Record top-level safe def/class names for deferred inner-function resolution,
        # while visiting top-level statements strictly in execution order so calling
        # builtin `compile()` on line 1 before `def compile()` on line 10 is still caught.
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._module_top_defs.setdefault(stmt.name, stmt.lineno)
        for stmt in node.body:
            self.visit(stmt)

    def _visit_function_common(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Visit decorators, defaults, annotations, and PEP 695 type_params in enclosing scope FIRST!
        for dec in node.decorator_list:
            self.visit(dec)
        for tp in getattr(node, "type_params", ()):
            self.visit(tp)
        for d in node.args.defaults:
            self.visit(d)
        for d in node.args.kw_defaults:
            if d is not None:
                self.visit(d)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.annotation is not None:
                self.visit(arg.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        if node.returns is not None:
            self.visit(node.returns)

        # Register function name as safe local def in enclosing scope (e.g. `def compile(...)`)
        self.cur.safe_defs.add(node.name)

        # Open lexical child scope with parameters as safe local bindings
        frame = _ScopeFrame()
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            frame.safe_defs.add(arg.arg)
        if node.args.vararg:
            frame.safe_defs.add(node.args.vararg.arg)
        if node.args.kwarg:
            frame.safe_defs.add(node.args.kwarg.arg)
        self.scopes.append(frame)
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_common(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_common(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for tp in getattr(node, "type_params", ()):
            self.visit(tp)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self.cur.safe_defs.add(node.name)

        self.scopes.append(_ScopeFrame())
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            # CRITICAL FIX over v2: `import importlib.metadata` binds `importlib` -> `importlib`,
            # NOT `importlib.metadata`! Only `asname` binds directly to the dotted leaf.
            if alias.asname:
                as_name = alias.asname
                bound_mod = alias.name
            else:
                as_name = alias.name.split(".", 1)[0]
                bound_mod = as_name
            self.cur.module_aliases[as_name] = bound_mod
            if alias.name == "importlib" or alias.name.startswith("importlib."):
                self._imported_importlib = True

            if _matches_forbidden_prefix(alias.name, self.forbidden):
                self.layer_errors.append(
                    f"{self.module_name}:{node.lineno} imports forbidden '{alias.name}'"
                )
            elif not self.allow_dynamic and alias.name in {
                "importlib._bootstrap",
                "importlib._bootstrap_external",
                "_frozen_importlib",
                "_frozen_importlib_external",
                "_imp",
            }:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} imports internal loader '{alias.name}'"
                )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        resolved_base, escaped = _resolve_relative_module_v3(
            self.norm_mod_name, node.level, node.module, self.is_package_init
        )
        if escaped:
            self.layer_errors.append(
                f"{self.module_name}:{node.lineno} relative import escapes package root"
            )
        if resolved_base and _matches_forbidden_prefix(resolved_base, self.forbidden):
            self.layer_errors.append(
                f"{self.module_name}:{node.lineno} from-imports forbidden '{resolved_base}'"
            )
        else:
            for alias in node.names:
                if alias.name == "*":
                    if any(
                        bad.startswith(resolved_base + ".")
                        for bad in self.forbidden
                        if resolved_base
                    ):
                        self.layer_errors.append(
                            f"{self.module_name}:{node.lineno} wildcard 'from {resolved_base} import *' exposes forbidden sublayer"
                        )
                    elif not self.allow_dynamic and resolved_base in _DANGEROUS_MODULES | {"ctypes"}:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} wildcard import from sensitive module '{resolved_base}'"
                        )
                    continue
                full_cand = (
                    f"{resolved_base}.{alias.name}".strip(".") if resolved_base else alias.name
                )
                if _matches_forbidden_prefix(full_cand, self.forbidden):
                    self.layer_errors.append(
                        f"{self.module_name}:{node.lineno} from-imports forbidden submodule '{full_cand}'"
                    )

        if resolved_base == "importlib" or resolved_base.startswith("importlib."):
            self._imported_importlib = True

        # Track imported bindings
        for alias in node.names:
            if alias.name == "*":
                continue
            local_nm = alias.asname or alias.name
            if resolved_base == "builtins" and alias.name in (*_DANGEROUS_BUILTINS, "getattr"):
                self.cur.dangerous_aliases[local_nm] = f"builtins.{alias.name}"
            elif resolved_base == "sys" and alias.name == "modules":
                self.cur.sys_modules_aliases.add(local_nm)
            elif resolved_base == "sys" and alias.name == "_getframe":
                self.cur.dangerous_aliases[local_nm] = "sys._getframe"
            elif resolved_base == "inspect" and alias.name == "currentframe":
                self.cur.dangerous_aliases[local_nm] = "inspect.currentframe"
            elif resolved_base == "ctypes" and alias.name in _DANGEROUS_CTYPES_ATTRS:
                self.cur.dangerous_aliases[local_nm] = f"ctypes.{alias.name}"
                if not self.allow_dynamic and alias.name == "pythonapi":
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} imports ctypes.pythonapi C-API bridge"
                    )
            elif resolved_base == "operator" and alias.name in {"call", "attrgetter", "methodcaller"}:
                self.cur.dangerous_aliases[local_nm] = f"operator.{alias.name}"
            elif resolved_base in _DANGEROUS_MODULES:
                self.cur.dangerous_aliases[local_nm] = f"{resolved_base}.{alias.name}"
            elif resolved_base and resolved_base not in _DANGEROUS_MODULES and alias.name in _DANGEROUS_BUILTINS:
                self.cur.safe_defs.add(local_nm)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            self._bind_assignment_target(target, node.value)
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            self._bind_assignment_target(node.target, node.value)
        self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._bind_assignment_target(node.target, node.value)
        self.visit(node.target)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        # Propagate dangerous match subjects (e.g. `match __import__: case loader:`)
        subj_danger = False
        if isinstance(node.subject, ast.Name) and (
            (node.subject.id in _DANGEROUS_BUILTINS and not self._is_safe_def(node.subject.id))
            or self._get_dangerous_alias(node.subject.id) is not None
        ):
            subj_danger = True
        for case in node.cases:
            if subj_danger:
                for sub in ast.walk(case.pattern):
                    if isinstance(sub, ast.MatchAs) and sub.name:
                        self.cur.dangerous_aliases[sub.name] = "match_bound_dangerous"
            self.visit(case.pattern)
            if case.guard is not None:
                self.visit(case.guard)
            for stmt in case.body:
                self.visit(stmt)

    def visit_Name(self, node: ast.Name) -> None:
        if self.allow_dynamic:
            return
        # Flag unshadowed bare references to `__import__`, `eval`, `exec`, `compile`
        # in ANY Load position (catches `operator.call(__import__, ...)`, `functools.partial`,
        # `IfExp`, `[__import__][0]`, `AnnAssign`, `Tuple` unpack, `match __import__`, lambdas!)
        if isinstance(node.ctx, ast.Load) and node.id in _DANGEROUS_BUILTINS:
            if not self._is_safe_def(node.id):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} references forbidden dynamic builtin '{node.id}'"
                )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if not self.allow_dynamic:
            if node.attr in {"__builtins__", "__globals__", "__subclasses__", "f_builtins"}:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} restricted reflection attribute '.{node.attr}'"
                )
            else:
                root, full = self._resolve_attr_chain(node)
                if root == "ctypes" and (
                    node.attr in _DANGEROUS_CTYPES_ATTRS
                    or any(seg in _DANGEROUS_CTYPES_ATTRS for seg in full.split(".")[1:])
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} restricted ctypes native bridge '{full}'"
                    )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if not self.allow_dynamic:
            if self._is_builtins_or_dangerous_dict_expr(node.value):
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} subscript reflection on builtins/module namespace"
                )
            elif self._is_sys_modules_expr(node.value):
                self._check_sys_modules_key(node.slice, node.lineno, "sys.modules[]")
            elif self._is_namespace_dict_call(node.value):
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    if node.slice.value in _SENSITIVE_NAMESPACE_KEYS:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} namespace reflection '{node.slice.value}'"
                        )
                else:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} non-literal globals()/locals() subscript"
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self.allow_dynamic:
            self.generic_visit(node)
            return

        func = node.func

        # Check chained calls like `getattr(x, 'import_module')('src.infra.db')` or
        # `operator.attrgetter('import_module')(importlib)` before generic recursion.
        if isinstance(func, ast.Call):
            inner_func = func.func
            if isinstance(inner_func, ast.Name) and inner_func.id == "getattr" and not self._is_safe_def("getattr"):
                self._check_getattr_call(func, outer_call=node)
                self._safe_call_arg_node_ids.add(id(func))
            elif isinstance(inner_func, ast.Attribute):
                r_in, full_in = self._resolve_attr_chain(inner_func)
                if r_in == "operator" and inner_func.attr in {"attrgetter", "methodcaller"}:
                    self._check_operator_call(inner_func.attr, func, full_in, outer_call=node)
                    self._safe_call_arg_node_ids.add(id(func))

        # Unwrap obfuscated call targets: NamedExpr / BoolOp / IfExp
        unwrapped = func
        if isinstance(unwrapped, ast.NamedExpr):
            unwrapped = unwrapped.value
        elif isinstance(unwrapped, ast.BoolOp):
            for v in unwrapped.values:
                if isinstance(v, ast.Name) and (
                    (v.id in _DANGEROUS_BUILTINS and not self._is_safe_def(v.id))
                    or v.id == "getattr"
                    or self._get_dangerous_alias(v.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} obfuscated boolean call on '{v.id}'"
                    )
        elif isinstance(unwrapped, ast.IfExp):
            for branch in (unwrapped.body, unwrapped.orelse):
                if isinstance(branch, ast.Name) and (
                    (branch.id in _DANGEROUS_BUILTINS and not self._is_safe_def(branch.id))
                    or branch.id == "getattr"
                    or self._get_dangerous_alias(branch.id) is not None
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} obfuscated conditional call on '{branch.id}'"
                    )

        # 1. Direct Name calls
        if isinstance(unwrapped, ast.Name):
            fname = unwrapped.id
            mapped = self._get_dangerous_alias(fname)
            if mapped:
                if mapped.endswith(".import_module"):
                    self._check_import_module_call(node, mapped)
                elif mapped in {"operator.attrgetter", "operator.methodcaller", "operator.call"}:
                    if id(node) not in self._safe_call_arg_node_ids:
                        self._check_operator_call(mapped.split(".", 1)[1], node, mapped)
                else:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls dangerous alias '{fname}' -> '{mapped}'"
                    )
            elif fname == "getattr" and not self._is_safe_def("getattr"):
                if id(node) not in self._safe_call_arg_node_ids:
                    self._check_getattr_call(node)
            elif fname == "vars" and not self._is_safe_def("vars") and len(node.args) == 1:
                root, full = self._resolve_attr_chain(node.args[0])
                if root in {"builtins", "__builtins__", "importlib", "ctypes", "sys"} or full in _DANGEROUS_MODULES:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} vars() reflection on restricted module '{full or root}'"
                    )

        # 2. Attribute calls
        elif isinstance(unwrapped, ast.Attribute):
            attr = unwrapped.attr
            # Check `sys.modules.get(...)` / `.pop(...)` / `.setdefault(...)`
            if self._is_sys_modules_expr(unwrapped.value):
                if attr in _SENSITIVE_SYS_MODULES_METHODS and node.args:
                    self._check_sys_modules_key(node.args[0], node.lineno, f"sys.modules.{attr}()")
                elif attr not in _SAFE_SYS_MODULES_METHODS and attr not in {"__contains__"}:
                    if attr in {"values", "items"}:
                        self.dynamic_errors.append(
                            f"{self.module_name}:{node.lineno} sys.modules.{attr}() bulk reflection"
                        )
            # Check `builtins.__dict__.get(...)` or `globals().get('__builtins__')`
            elif self._is_builtins_or_dangerous_dict_expr(unwrapped.value) and attr in _SENSITIVE_SYS_MODULES_METHODS:
                self.dynamic_errors.append(
                    f"{self.module_name}:{node.lineno} builtins/module dict .{attr}() reflection"
                )
            elif self._is_namespace_dict_call(unwrapped.value) and attr in _SENSITIVE_SYS_MODULES_METHODS:
                ok_k, key_val = _extract_str_arg(node, 0, ())
                if not ok_k or key_val in _SENSITIVE_NAMESPACE_KEYS:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} globals()/locals().{attr}() reflection"
                    )
            else:
                resolved_root, full_call = self._resolve_attr_chain(unwrapped)
                if attr == "import_module" and resolved_root == "importlib":
                    self._check_import_module_call(node, full_call)
                elif attr == "__import__":
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls forbidden __import__()"
                    )
                elif resolved_root in {"builtins", "__builtins__"} and attr in {*_DANGEROUS_BUILTINS, "getattr"}:
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} calls '{full_call}()'"
                    )
                elif resolved_root == "operator" and attr in {"call", "attrgetter", "methodcaller"}:
                    if id(node) not in self._safe_call_arg_node_ids:
                        self._check_operator_call(attr, node, full_call)
                elif (
                    full_call in _LOW_LEVEL_LOADERS_FULL
                    or attr in {"spec_from_file_location", "SourceFileLoader", "ExtensionFileLoader", "SourcelessFileLoader"}
                ):
                    self.dynamic_errors.append(
                        f"{self.module_name}:{node.lineno} low-level dynamic loader '{full_call or attr}()'"
                    )

        self.generic_visit(node)


def scan_python_ast_violations_v3(
    source: str,
    module_name: str,
    forbidden_layer_prefixes: tuple[str, ...] = (),
    allow_dynamic_imports: bool = False,
    is_package_init: bool | None = None,
) -> dict[str, list[str]]:
    """
    Hardened Python 3.14 scope-aware static layer & dynamic-evasion analyzer (v3 candidate).
    Drop-in replacement for `protocol/smard_gatekeeper.py::scan_python_ast_violations`.
    """
    clean_src = source.lstrip("\ufeff")
    tree = ast.parse(clean_src)
    if is_package_init is None:
        is_package_init = module_name.endswith(".__init__")
    norm_mod_name = module_name[:-9] if module_name.endswith(".__init__") else module_name

    visitor = _PythonAstSecurityVisitorV3(
        module_name=module_name,
        norm_mod_name=norm_mod_name,
        is_package_init=bool(is_package_init),
        forbidden_layer_prefixes=forbidden_layer_prefixes,
        allow_dynamic_imports=allow_dynamic_imports,
    )
    visitor.visit(tree)

    return {
        "layer_violations": sorted(set(visitor.layer_errors)),
        "dynamic_import_violations": [] if allow_dynamic_imports else sorted(set(visitor.dynamic_errors)),
    }
