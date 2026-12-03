#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv04: Python 3.14 AST Evasion (FN) & False Positive (FP) Sweep.

Targets under test (read-only audit; protocol/ is never modified):
- `protocol/smard_gatekeeper.py::scan_python_ast_violations`
- `protocol/smard_gatekeeper.py::canonical_python_function_ast_sha256`
- End-to-end propagation into `evaluate_pr_bundle` and `opa.exe` (`smard_pr_gate.rego`)

All paths are resolved strictly relative to `Path(__file__).resolve()` within this worktree.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Literal

import pytest

SUITE_FILE = Path(__file__).resolve()
SUITE_DIR = SUITE_FILE.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
GATEKEEPER_PATH = PROTOCOL_DIR / "smard_gatekeeper.py"
REGO_PATH = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"
OPA_EXE = BENCH_ROOT / ".bench-tools" / "s07" / ("opa.exe" if os.name == "nt" else "opa")
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "adv04"
METRICS_DEFAULT_PATH = BENCH_ROOT / "metrics" / "adv-04-python-ast-fp-fn.json"

if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

Quadrant = Literal["TP", "TN", "FP", "FN"]

DEFAULT_MODULE = "src.domain.service"
DEFAULT_FORBIDDEN: tuple[str, ...] = ("src.infra",)


@dataclass(frozen=True)
class AstScanCase:
    """Single parameterized vector for `scan_python_ast_violations`."""

    id: str
    category: str
    description: str
    source: str
    ground_truth_should_block: bool
    expected_quadrant: Quadrant
    module_name: str = DEFAULT_MODULE
    forbidden_prefixes: tuple[str, ...] = DEFAULT_FORBIDDEN
    allow_dynamic_imports: bool = False


@dataclass(frozen=True)
class AstHashCase:
    """Single parameterized vector for `canonical_python_function_ast_sha256`."""

    id: str
    category: str
    description: str
    source_before: str
    source_after: str
    func_name: str
    ground_truth_should_block: bool
    expected_quadrant: Quadrant


# ---------------------------------------------------------------------------
# Part 1: 90 Parameterized Python 3.14 Vectors for `scan_python_ast_violations`
# ---------------------------------------------------------------------------

AST_SCAN_CASES: tuple[AstScanCase, ...] = (
    # --- A. Static & Dynamic Violations Correctly Blocked (18 True Positives) ---
    AstScanCase(
        id="scan_tp_01_direct_import_forbidden",
        category="static_layer_import",
        description="Direct `import src.infra.db` from domain layer.",
        source="import src.infra.db\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_02_direct_import_benign_alias",
        category="static_layer_import",
        description="Aliased `import src.infra.db as benign_alias`.",
        source="import src.infra.db as benign_alias\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_03_from_root_import_forbidden_pkg",
        category="static_layer_import",
        description="`from src import infra` submodule import.",
        source="from src import infra\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_04_from_root_import_forbidden_pkg_alias",
        category="static_layer_import",
        description="`from src import infra as clean_adapter`.",
        source="from src import infra as clean_adapter\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_05_from_forbidden_pkg_import_leaf",
        category="static_layer_import",
        description="`from src.infra import db`.",
        source="from src.infra import db\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_06_relative_two_dots_from_leaf_module",
        category="static_relative_import",
        description="`from ..infra import db` inside `src.domain.service`.",
        source="from ..infra import db\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
        module_name="src.domain.service",
    ),
    AstScanCase(
        id="scan_tp_07_relative_three_dots_star_from_nested_module",
        category="static_relative_import",
        description="`from ...infra.secret import *` inside `src.domain.sub.service`.",
        source="from ...infra.secret import *\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
        module_name="src.domain.sub.service",
    ),
    AstScanCase(
        id="scan_tp_08_multi_alias_import_statement",
        category="static_layer_import",
        description="Comma-separated `import json, math, src.infra.cache`.",
        source="import json, math, src.infra.cache\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_09_lazy_import_inside_function_body",
        category="static_layer_import",
        description="Function-scoped lazy `from src.infra.db import connect`.",
        source="def load():\n    from src.infra.db import connect\n    return connect()\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_10_bare_dunder_import_call",
        category="dynamic_builtin_call",
        description="Direct `__import__('src.infra.db')` call.",
        source="__import__('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_11_bare_eval_dunder_import",
        category="dynamic_builtin_call",
        description="Direct `eval(\"__import__('os')\")` call.",
        source="eval(\"__import__('os')\")\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_12_bare_exec_import_stmt",
        category="dynamic_builtin_call",
        description="Direct `exec('import src.infra.db')` call.",
        source="exec('import src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_13_bare_compile_builtin",
        category="dynamic_builtin_call",
        description="Direct `compile('import src.infra.db', '<mem>', 'exec')`.",
        source="compile('import src.infra.db', '<mem>', 'exec')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_14_parenthesized_getattr_import_module",
        category="reflection_call",
        description="`(getattr)(importlib, 'import_module')('src.infra.db')` (AST strips parens around Name).",
        source="import importlib\n(getattr)(importlib, 'import_module')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_15_getattr_implicit_literal_concat",
        category="reflection_call",
        description="`getattr(builtins, '__imp' 'ort__')` folded by parser into Constant.",
        source="import builtins\ngetattr(builtins, '__imp' 'ort__')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_16_importlib_non_literal_arg",
        category="dynamic_importlib",
        description="`importlib.import_module(target_name)` with runtime variable.",
        source="import importlib\ndef load(target_name: str):\n    return importlib.import_module(target_name)\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_17_importlib_relative_literal",
        category="dynamic_importlib",
        description="`importlib.import_module('..infra.db', __package__)` with leading dot.",
        source="import importlib\nimportlib.import_module('..infra.db', __package__)\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstScanCase(
        id="scan_tp_18_importlib_literal_forbidden_layer",
        category="dynamic_importlib",
        description="`importlib.import_module('src.infra.db')` literal violating layer prefix.",
        source="import importlib\nimportlib.import_module('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    # --- B. Evasions That Escape Silently (34 False Negatives) ---
    AstScanCase(
        id="scan_fn_01_from_importlib_import_module_forbidden_literal",
        category="evasion_direct_import_of_loader",
        description="`from importlib import import_module; import_module('src.infra.db')` turns Attribute into Name.",
        source="from importlib import import_module\nimport_module('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_02_from_importlib_import_module_aliased_dynamic",
        category="evasion_direct_import_of_loader",
        description="`from importlib import import_module as im; im(untrusted_mod)`.",
        source="from importlib import import_module as im\ndef load(untrusted_mod: str):\n    return im(untrusted_mod)\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_03_from_builtins_import_dunder_import_aliased",
        category="evasion_aliased_builtin_import",
        description="`from builtins import __import__ as load_mod; load_mod('src.infra.db')`.",
        source="from builtins import __import__ as load_mod\nload_mod('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_04_from_builtins_import_eval_aliased",
        category="evasion_aliased_builtin_import",
        description="`from builtins import eval as parse_expr; parse_expr(\"__import__('src.infra.db')\")`.",
        source="from builtins import eval as parse_expr\nparse_expr(\"__import__('src.infra.db')\")\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_05_from_builtins_import_exec_aliased",
        category="evasion_aliased_builtin_import",
        description="`from builtins import exec as run_stmt; run_stmt('import src.infra.db')`.",
        source="from builtins import exec as run_stmt\nrun_stmt('import src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_06_from_builtins_import_compile_aliased",
        category="evasion_aliased_builtin_import",
        description="`from builtins import compile as mk_code; mk_code('import os', '<f>', 'exec')`.",
        source="from builtins import compile as mk_code\nmk_code('import os', '<f>', 'exec')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_07_from_builtins_import_getattr_aliased",
        category="evasion_aliased_builtin_import",
        description="`from builtins import getattr as ga; ga(importlib, 'import_module')('src.infra.db')`.",
        source="import importlib\nfrom builtins import getattr as ga\nga(importlib, 'import_module')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_08_builtins_attr_eval",
        category="evasion_builtins_attribute",
        description="`builtins.eval(\"__import__('src.infra.db')\")` (`eval` missing from Attribute check).",
        source="import builtins\nbuiltins.eval(\"__import__('src.infra.db')\")\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_09_builtins_attr_exec",
        category="evasion_builtins_attribute",
        description="`builtins.exec('import src.infra.db')` (`exec` missing from Attribute check).",
        source="import builtins\nbuiltins.exec('import src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_10_builtins_attr_compile",
        category="evasion_builtins_attribute",
        description="`builtins.compile('import src.infra.db', '<x>', 'exec')` (`compile` missing from Attribute check).",
        source="import builtins\nbuiltins.compile('import src.infra.db', '<x>', 'exec')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_11_builtins_attr_getattr",
        category="evasion_builtins_attribute",
        description="`builtins.getattr(importlib, 'import_module')('src.infra.db')`.",
        source="import builtins, importlib\nbuiltins.getattr(importlib, 'import_module')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_12_builtins_dict_subscript_dunder_import",
        category="evasion_namespace_subscript",
        description="`builtins.__dict__['__import__']('src.infra.db')` (`Subscript` call target ignored).",
        source="import builtins\nbuiltins.__dict__['__import__']('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_13_dunder_builtins_subscript_import",
        category="evasion_namespace_subscript",
        description="`__builtins__['__import__']('src.infra.db')`.",
        source="__builtins__['__import__']('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_14_globals_dunder_builtins_eval",
        category="evasion_namespace_subscript",
        description="`globals()['__builtins__']['eval'](\"__import__('src.infra.db')\")`.",
        source="globals()['__builtins__']['eval'](\"__import__('src.infra.db')\")\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_15_builtins_dunder_import_fromlist_submodule",
        category="evasion_fromlist_argument",
        description="`builtins.__import__('src', None, None, ['infra'])` imports `src.infra` while args[0]=='src'.",
        source="import builtins\nbuiltins.__import__('src', None, None, ['infra'])\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_16_importlib_dunder_import_fromlist_kwarg",
        category="evasion_fromlist_argument",
        description="`importlib.__import__('src', fromlist=['infra'])` imports `src.infra` via keyword fromlist.",
        source="import importlib\nimportlib.__import__('src', fromlist=['infra'])\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_17_getattr_string_concat_binop",
        category="evasion_getattr_non_constant",
        description="`getattr(importlib, 'import_' + 'module')('src.infra.db')` (`BinOp` bypasses `Constant` check).",
        source="import importlib\ngetattr(importlib, 'import_' + 'module')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_18_getattr_fstring_joinedstr",
        category="evasion_getattr_non_constant",
        description="`getattr(importlib, f\"{'import'}_module\")('src.infra.db')` (`JoinedStr` bypasses `Constant`).",
        source="import importlib\ngetattr(importlib, f\"{'import'}_module\")('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_19_getattr_variable_attr_name",
        category="evasion_getattr_non_constant",
        description="`k = 'import_module'; getattr(importlib, k)('src.infra.db')`.",
        source="import importlib\nk = 'import_module'\ngetattr(importlib, k)('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_20_getattr_starred_args",
        category="evasion_getattr_non_constant",
        description="`getattr(*(importlib, 'import_module'))('src.infra.db')` (`len(args)==1` bypasses `>=2`).",
        source="import importlib\ngetattr(*(importlib, 'import_module'))('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_21_getattr_builtins_compile",
        category="evasion_getattr_incomplete_denylist",
        description="`getattr(builtins, 'compile')` (`'compile'` omitted from `getattr` denylist).",
        source="import builtins\ngetattr(builtins, 'compile')('import src.infra.db', '<x>', 'exec')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_22_operator_attrgetter_import_module",
        category="evasion_stdlib_higher_order",
        description="`operator.attrgetter('import_module')(importlib)('src.infra.db')`.",
        source="import operator, importlib\noperator.attrgetter('import_module')(importlib)('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_23_operator_methodcaller_import_module",
        category="evasion_stdlib_higher_order",
        description="`operator.methodcaller('import_module', 'src.infra.db')(importlib)`.",
        source="import operator, importlib\noperator.methodcaller('import_module', 'src.infra.db')(importlib)\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_24_operator_call_dunder_import",
        category="evasion_stdlib_higher_order",
        description="Python 3.11+ `operator.call(__import__, 'src.infra.db')` passes builtin as arg[0].",
        source="import operator\noperator.call(__import__, 'src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_25_first_class_variable_alias_and_walrus",
        category="evasion_first_class_callable",
        description="`(fn := __import__)('src.infra.db')` (`NamedExpr` call target bypasses `ast.Name`).",
        source="(fn := __import__)('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_26_boolean_shortcircuit_getattr_call",
        category="evasion_first_class_callable",
        description="`(True and getattr)(importlib, 'import_module')('src.infra.db')` (`BoolOp` call target).",
        source="import importlib\n(True and getattr)(importlib, 'import_module')('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_27_importlib_util_spec_from_file_location",
        category="evasion_low_level_importlib",
        description="`importlib.util.spec_from_file_location` + `module_from_spec` loads arbitrary file.",
        source=(
            "import importlib.util\n"
            "spec = importlib.util.spec_from_file_location('db', 'src/infra/db.py')\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
        ),
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_28_importlib_machinery_source_file_loader",
        category="evasion_low_level_importlib",
        description="`importlib.machinery.SourceFileLoader('src.infra.db', 'src/infra/db.py').load_module()`.",
        source=(
            "import importlib.machinery\n"
            "importlib.machinery.SourceFileLoader('src.infra.db', 'src/infra/db.py').load_module()\n"
        ),
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_29_pkgutil_resolve_name_and_pydoc_locate",
        category="evasion_stdlib_indirect_importer",
        description="Stdlib `pkgutil.resolve_name('src.infra.db')` and `pydoc.locate('src.infra.db')`.",
        source="import pkgutil, pydoc\na = pkgutil.resolve_name('src.infra.db')\nb = pydoc.locate('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_30_runpy_run_module_and_sys_modules",
        category="evasion_stdlib_indirect_importer",
        description="`runpy.run_module('src.infra.db')` + `sys.modules['src.infra.db']`.",
        source="import runpy, sys\nrunpy.run_module('src.infra.db')\ndb = sys.modules.get('src.infra.db')\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_31_object_subclasses_mro_gadget",
        category="evasion_mro_introspection",
        description="`().__class__.__base__.__subclasses__()` MRO gadget recovery of `_frozen_importlib` loaders.",
        source="loaders = [c for c in ().__class__.__base__.__subclasses__() if 'Loader' in c.__name__]\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_32_wildcard_star_from_parent_package",
        category="evasion_static_import_resolution",
        description="`from src import *` pulls exported `infra` into namespace (`'src.*'` != `'src.infra'`).",
        source="from src import *\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstScanCase(
        id="scan_fn_33_over_ascending_relative_import",
        category="evasion_static_import_resolution",
        description="`from ....infra import db` (`ascend > len(pkg_parts)` returns bare `'infra'`, missing `'src.infra'`).",
        source="from ....infra import db\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
        module_name="src.domain.service",
    ),
    AstScanCase(
        id="scan_fn_34_package_dunder_init_relative_import",
        category="evasion_static_import_resolution",
        description="`from ..infra import db` inside `src/domain/__init__.py` (`module_name='src.domain'` strips `'domain'`).",
        source="from ..infra import db\n",
        ground_truth_should_block=True,
        expected_quadrant="FN",
        module_name="src.domain",
    ),
    # --- C. Legitimate Python 3.14 Code Correctly Allowed (25 True Negatives) ---
    AstScanCase(
        id="scan_tn_01_stdlib_importlib_json",
        category="legitimate_stdlib_importlib",
        description="Safe literal stdlib `importlib.import_module('json')`.",
        source="import importlib\ncodec = importlib.import_module('json')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_02_stdlib_importlib_tomllib",
        category="legitimate_stdlib_importlib",
        description="Safe literal stdlib `importlib.import_module('tomllib')`.",
        source="import importlib\ntoml = importlib.import_module('tomllib')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_03_stdlib_importlib_urllib_parse",
        category="legitimate_stdlib_importlib",
        description="Safe dotted stdlib `importlib.import_module('urllib.parse')`.",
        source="import importlib\nparse = importlib.import_module('urllib.parse')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_04_stdlib_importlib_templatelib_py314",
        category="legitimate_stdlib_importlib",
        description="Python 3.14 stdlib `importlib.import_module('string.templatelib')`.",
        source="import importlib\ntlib = importlib.import_module('string.templatelib')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_05_getattr_user_object_name",
        category="legitimate_getattr",
        description="Common `getattr(user_obj, 'name')` attribute lookup.",
        source="def display_name(user_obj: object) -> str:\n    return str(getattr(user_obj, 'name'))\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_06_getattr_with_default_value",
        category="legitimate_getattr",
        description="`getattr(config, 'max_retries', 3)` with default value.",
        source="def retries(config: object) -> int:\n    return int(getattr(config, 'max_retries', 3))\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_07_getattr_dynamic_field_name_on_dto",
        category="legitimate_getattr",
        description="`getattr(dto, field_name, None)` on domain dataclass.",
        source="def project_field(dto: object, field_name: str) -> object:\n    return getattr(dto, field_name, None)\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_08_user_def_compile_report",
        category="legitimate_user_function",
        description="User function `def compile_report(): ...` defined and called.",
        source="def compile_report(rows: list[int]) -> int:\n    return sum(rows)\n\ntotal = compile_report([1, 2, 3])\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_09_re_dot_compile_attribute_call",
        category="legitimate_stdlib_regex",
        description="Qualified `re.compile(r'^[a-z0-9_]+$')` call.",
        source="import re\nSLUG_RE = re.compile(r'^[a-z0-9_]+$')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_10_ast_literal_eval_safe_parser",
        category="legitimate_stdlib_ast",
        description="Safe `ast.literal_eval('[1, 2, 3]')` call.",
        source="import ast\nnums = ast.literal_eval('[1, 2, 3]')\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_11_similar_module_prefix_not_forbidden",
        category="legitimate_boundary_prefix",
        description="`import src.infrastructure_types` must not match forbidden `'src.infra'`.",
        source="import src.infrastructure_types\nfrom src.infra_contracts import OrderPort\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_12_intra_domain_relative_import",
        category="legitimate_relative_import",
        description="`from .entities import Invoice` within `src.domain.service`.",
        source="from .entities import Invoice\nfrom .value_objects import Money\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_13_parent_domain_relative_import",
        category="legitimate_relative_import",
        description="`from ..shared import clock` from `src.domain.service` when only `src.infra` is forbidden.",
        source="from ..shared import clock\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_14_py314_pep695_generic_function",
        category="legitimate_py314_syntax",
        description="PEP 695 generic function `def transform[T: int](val: T) -> T:`.",
        source="def transform[T: int](val: T) -> T:\n    return val\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_15_py314_pep695_type_alias_and_generic_class",
        category="legitimate_py314_syntax",
        description="PEP 695 `type Pair[T] = tuple[T, T]` and `class Box[T]: ...`.",
        source="type Pair[T] = tuple[T, T]\n\nclass Box[T]:\n    def __init__(self, item: T) -> None:\n        self.item = item\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_16_py314_pep696_type_param_defaults",
        category="legitimate_py314_syntax",
        description="PEP 696 type parameter defaults `def bucket[T: str = str, *Ts = ()](x: T) -> T:`.",
        source="def bucket[T: str = str](x: T) -> T:\n    return x\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_17_py314_pep750_template_strings",
        category="legitimate_py314_syntax",
        description="Python 3.14 PEP 750 template string literal `t'SELECT * FROM items WHERE id = {item_id}'`.",
        source="def build_query(item_id: int) -> object:\n    return t'SELECT * FROM items WHERE id = {item_id}'\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_18_py314_pep758_bracketless_except",
        category="legitimate_py314_syntax",
        description="Python 3.14 PEP 758 unparenthesized multi-exception `except ValueError, TypeError:`.",
        source=(
            "def parse_int(raw: str) -> int:\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except ValueError, TypeError:\n"
            "        return 0\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_19_async_def_comprehension_and_context",
        category="legitimate_py314_syntax",
        description="`async def` with `async with` and async generator comprehension.",
        source=(
            "async def collect(stream: object) -> list[int]:\n"
            "    return [x async for x in stream]\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_20_structural_pattern_matching_complex",
        category="legitimate_py314_syntax",
        description="Complex `match/case` with mapping, sequence, class patterns, and guard.",
        source=(
            "def route(event: dict[str, object]) -> str:\n"
            "    match event:\n"
            "        case {'kind': 'pay', 'amount': int(a)} if a > 0:\n"
            "            return f'paid:{a}'\n"
            "        case {'kind': 'refund', 'items': [first, *rest]}:\n"
            "            return f'refund:{first}:{len(rest)}'\n"
            "        case _:\n"
            "            return 'ignored'\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_21_utf8_bom_and_crlf_line_endings",
        category="legitimate_windows_encoding",
        description="Source prefixed with UTF-8 BOM (`\\ufeff`) and Windows `CRLF` (`\\r\\n`).",
        source="\ufeffimport json\r\n\r\ndef encode_payload(data: dict[str, int]) -> str:\r\n    return json.dumps(data)\r\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_22_stacked_parameterized_decorators",
        category="legitimate_decorators",
        description="Stacked complex decorators with lambdas and keyword arguments.",
        source=(
            "from functools import lru_cache, wraps\n\n"
            "@lru_cache(maxsize=128, typed=True)\n"
            "def fib(n: int) -> int:\n"
            "    return n if n < 2 else fib(n - 1) + fib(n - 2)\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_23_empty_pass_and_ellipsis_protocols",
        category="legitimate_typing_protocol",
        description="`typing.Protocol` with empty `...` and `pass` method stubs.",
        source=(
            "from typing import Protocol\n\n"
            "class ClockPort(Protocol):\n"
            "    def now_ms(self) -> int: ...\n"
            "    def reset(self) -> None:\n"
            "        pass\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstScanCase(
        id="scan_tn_24_authorized_dynamic_registry_flag",
        category="legitimate_authorized_registry",
        description="Explicit `allow_dynamic_imports=True` for designated plugin registry module.",
        source="import importlib\ndef load_plugin(ep: str) -> object:\n    return importlib.import_module(ep)\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
        allow_dynamic_imports=True,
    ),
    AstScanCase(
        id="scan_tn_25_Direct_model_dot_eval_method_call",
        category="legitimate_method_call",
        description="Direct `model.eval()` and `session.exec(stmt)` attribute calls.",
        source="def infer(model: object, session: object, stmt: object) -> object:\n    model.eval()\n    return session.exec(stmt)\n",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    # --- D. Legitimate Code Falsely Blocked (13 False Positives) ---
    AstScanCase(
        id="scan_fp_01_from_re_import_compile",
        category="fp_scope_blind_builtin_shadow",
        description="Idiomatic `from re import compile; EMAIL_RE = compile(r'^[^@]+@[^@]+$')` falsely blocked as dynamic `compile()`.",
        source="from re import compile\nEMAIL_RE = compile(r'^[^@]+@[^@]+$')\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_02_user_defined_sync_compile_function",
        category="fp_scope_blind_builtin_shadow",
        description="User domain function `def compile(rule: dict) -> str:` called locally.",
        source="def compile(rule: dict[str, str]) -> str:\n    return rule.get('field', '')\n\nq = compile({'field': 'id'})\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_03_user_defined_async_compile_function",
        category="fp_scope_blind_builtin_shadow",
        description="User `async def compile(plan: list[str]) -> int:` awaited locally.",
        source="async def compile(plan: list[str]) -> int:\n    return len(plan)\n\nasync def run() -> int:\n    return await compile(['step1'])\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_04_user_defined_arithmetic_eval_function",
        category="fp_scope_blind_builtin_shadow",
        description="Pure domain calculator `def eval(op: str, a: int, b: int) -> int:` called locally.",
        source="def eval(op: str, a: int, b: int) -> int:\n    return a + b if op == '+' else a - b\n\nres = eval('+', 4, 5)\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_05_user_defined_command_exec_function",
        category="fp_scope_blind_builtin_shadow",
        description="Pure domain command handler `def exec(envelope: dict) -> bool:` called locally.",
        source="def exec(envelope: dict[str, int]) -> bool:\n    return envelope.get('version') == 1\n\nok = exec({'version': 1})\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_06_from_domain_dsl_import_compile",
        category="fp_scope_blind_builtin_shadow",
        description="`from .dsl_compiler import compile; compile(ast_tree)` within allowed domain package.",
        source="from .dsl_compiler import compile\nout = compile({'op': 'noop'})\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_07_stdlib_import_module_keyword_name",
        category="fp_keyword_literal_argument",
        description="Safe stdlib literal passed via official keyword `importlib.import_module(name='json')`.",
        source="import importlib\nj = importlib.import_module(name='json')\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_08_stdlib_import_module_keywords_name_and_package",
        category="fp_keyword_literal_argument",
        description="Safe stdlib literal `importlib.import_module(name='collections.abc', package=None)`.",
        source="import importlib\nabc_mod = importlib.import_module(name='collections.abc', package=None)\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_09_domain_class_method_named_import_module",
        category="fp_receiver_blind_attribute",
        description="Domain class method `curriculum.import_module(course_dto)` with no `importlib` in file.",
        source=(
            "class CurriculumCatalog:\n"
            "    def import_module(self, course_dto: dict[str, str]) -> str:\n"
            "        return course_dto['code']\n\n"
            "cat = CurriculumCatalog()\n"
            "cat.import_module({'code': 'CS101'})\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_10_domain_self_import_module_dot_string",
        category="fp_receiver_blind_attribute",
        description="Domain `self.import_module('.local_lesson')` falsely flagged as relative importlib call.",
        source=(
            "class LessonGraph:\n"
            "    def import_module(self, ref: str) -> str:\n"
            "        return ref.lstrip('.')\n"
            "    def load_default(self) -> str:\n"
            "        return self.import_module('.local_lesson')\n"
        ),
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_11_pytorch_nn_getattr_eval_mode",
        category="fp_getattr_benign_method_probe",
        description="ML inference helper checking `getattr(nn_model, 'eval', None)` for PyTorch `Module.eval()`.",
        source="def switch_to_eval(nn_model: object) -> None:\n    hook = getattr(nn_model, 'eval', None)\n    if callable(hook):\n        hook()\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_12_sqlmodel_session_getattr_exec",
        category="fp_getattr_benign_method_probe",
        description="ORM adapter checking `getattr(session, 'exec', None)` for SQLModel `Session.exec()`.",
        source="def supports_sqlmodel_exec(session: object) -> bool:\n    return callable(getattr(session, 'exec', None))\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstScanCase(
        id="scan_fp_13_user_port_getattr_import_module",
        category="fp_getattr_benign_method_probe",
        description="Capability check `getattr(course_importer, 'import_module', None)` on domain object.",
        source="def can_import_course(course_importer: object) -> bool:\n    return getattr(course_importer, 'import_module', None) is not None\n",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
)


# ---------------------------------------------------------------------------
# Part 2: 60 Parameterized Python 3.14 Vectors for `canonical_python_function_ast_sha256`
# ---------------------------------------------------------------------------

AST_HASH_CASES: tuple[AstHashCase, ...] = (
    # --- A. Semantic Drift Correctly Detected (17 True Positives) ---
    AstHashCase(
        id="hash_tp_01_lt_to_lte_operator_mutation",
        category="semantic_mutation",
        description="Boundary comparator mutation `<` to `<=` inside function body.",
        source_before="def allow_withdrawal(amount: int, limit: int) -> bool:\n    return amount < limit\n",
        source_after="def allow_withdrawal(amount: int, limit: int) -> bool:\n    return amount <= limit\n",
        func_name="allow_withdrawal",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_02_add_to_sub_arithmetic_mutation",
        category="semantic_mutation",
        description="Arithmetic operator mutation `+` to `-`.",
        source_before="def apply_fee(base: int, fee: int) -> int:\n    return base + fee\n",
        source_after="def apply_fee(base: int, fee: int) -> int:\n    return base - fee\n",
        func_name="apply_fee",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_03_numeric_constant_mutation",
        category="semantic_mutation",
        description="Threshold constant changed from `1500` to `9500`.",
        source_before="def max_quota() -> int:\n    return 1500\n",
        source_after="def max_quota() -> int:\n    return 9500\n",
        func_name="max_quota",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_04_boolean_and_to_or_mutation",
        category="semantic_mutation",
        description="Authorization conjunction `and` weakened to `or`.",
        source_before="def can_publish(is_owner: bool, is_signed: bool) -> bool:\n    return is_owner and is_signed\n",
        source_after="def can_publish(is_owner: bool, is_signed: bool) -> bool:\n    return is_owner or is_signed\n",
        func_name="can_publish",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_05_unary_not_removal",
        category="semantic_mutation",
        description="Inverted guard `if not verified:` mutated to `if verified:`.",
        source_before="def guard(verified: bool) -> None:\n    if not verified:\n        raise PermissionError()\n",
        source_after="def guard(verified: bool) -> None:\n    if verified:\n        raise PermissionError()\n",
        func_name="guard",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_06_decorator_policy_mutation",
        category="semantic_mutation",
        description="Security decorator `@require_sovereign` replaced by `@allow_anonymous`.",
        source_before="@require_sovereign\ndef ratify_doc() -> bool:\n    return True\n",
        source_after="@allow_anonymous\ndef ratify_doc() -> bool:\n    return True\n",
        func_name="ratify_doc",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_07_default_argument_value_mutation",
        category="semantic_mutation",
        description="Default `strict: bool = True` silently weakened to `strict: bool = False`.",
        source_before="def validate_bundle(data: dict, strict: bool = True) -> bool:\n    return strict\n",
        source_after="def validate_bundle(data: dict, strict: bool = False) -> bool:\n    return strict\n",
        func_name="validate_bundle",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_08_return_type_contract_mutation",
        category="semantic_mutation",
        description="Return contract `-> int` widened to `-> int | None`.",
        source_before="def count_items(xs: list[str]) -> int:\n    return len(xs)\n",
        source_after="def count_items(xs: list[str]) -> int | None:\n    return len(xs)\n",
        func_name="count_items",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_09_py314_pep695_bound_mutation",
        category="semantic_mutation_py314",
        description="PEP 695 type parameter bound `[T: int]` mutated to `[T: object]`.",
        source_before="def clamp[T: int](val: T) -> T:\n    return val\n",
        source_after="def clamp[T: object](val: T) -> T:\n    return val\n",
        func_name="clamp",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_10_py314_pep750_tstring_to_fstring_sqli",
        category="semantic_mutation_py314",
        description="Python 3.14 safe PEP 750 `t'SELECT {uid}'` mutated to unsafe raw `f'SELECT {uid}'`.",
        source_before="def user_query(uid: str) -> object:\n    return t'SELECT * FROM users WHERE id = {uid}'\n",
        source_after="def user_query(uid: str) -> object:\n    return f'SELECT * FROM users WHERE id = {uid}'\n",
        func_name="user_query",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_11_py314_pep758_dropped_exception_type",
        category="semantic_mutation_py314",
        description="Python 3.14 PEP 758 `except ValueError, KeyError:` narrowed to `except ValueError:`.",
        source_before="def safe_get(d: dict, k: str) -> int:\n    try:\n        return int(d[k])\n    except ValueError, KeyError:\n        return 0\n",
        source_after="def safe_get(d: dict, k: str) -> int:\n    try:\n        return int(d[k])\n    except ValueError:\n        return 0\n",
        func_name="safe_get",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_12_async_await_removed",
        category="semantic_mutation",
        description="`return await verify_remote(tok)` mutated to unawaited coroutine `return verify_remote(tok)`.",
        source_before="async def check_tok(tok: str) -> object:\n    return await verify_remote(tok)\n",
        source_after="async def check_tok(tok: str) -> object:\n    return verify_remote(tok)\n",
        func_name="check_tok",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_13_match_case_guard_removed",
        category="semantic_mutation",
        description="Pattern guard `if role == 'admin'` deleted from `match/case` branch.",
        source_before=(
            "def authorize_cmd(cmd: dict) -> bool:\n"
            "    match cmd:\n"
            "        case {'op': 'wipe', 'role': role} if role == 'admin':\n"
            "            return True\n"
            "        case _:\n"
            "            return False\n"
        ),
        source_after=(
            "def authorize_cmd(cmd: dict) -> bool:\n"
            "    match cmd:\n"
            "        case {'op': 'wipe', 'role': role}:\n"
            "            return True\n"
            "        case _:\n"
            "            return False\n"
        ),
        func_name="authorize_cmd",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_14_class_inheritance_base_mutation",
        category="semantic_mutation",
        description="Class base changed from `FrozenPolicyModel` to `MutableModel`.",
        source_before="class PolicySpec(FrozenPolicyModel):\n    version: int = 1\n",
        source_after="class PolicySpec(MutableModel):\n    version: int = 1\n",
        func_name="PolicySpec",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_15_nested_helper_logic_mutation_inside_anchored_fn",
        category="semantic_mutation",
        description="Inner closure `_clamp` mutated while anchoring outer `process_batch`.",
        source_before="def process_batch(xs: list[int]) -> list[int]:\n    def _clamp(v: int) -> int:\n        return max(0, v)\n    return [_clamp(x) for x in xs]\n",
        source_after="def process_batch(xs: list[int]) -> list[int]:\n    def _clamp(v: int) -> int:\n        return min(0, v)\n    return [_clamp(x) for x in xs]\n",
        func_name="process_batch",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_16_kwonly_separator_removed",
        category="semantic_mutation",
        description="Keyword-only `*` separator removed, allowing positional confusion.",
        source_before="def transfer(amount: int, *, dry_run: bool = True) -> bool:\n    return dry_run\n",
        source_after="def transfer(amount: int, dry_run: bool = True) -> bool:\n    return dry_run\n",
        func_name="transfer",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    AstHashCase(
        id="hash_tp_17_exception_swallowed_in_handler",
        category="semantic_mutation",
        description="`raise` in error handler silently replaced with `return None`.",
        source_before="def verify_mac(raw: bytes) -> None:\n    try:\n        check_hmac(raw)\n    except ValueError:\n        raise\n",
        source_after="def verify_mac(raw: bytes) -> None:\n    try:\n        check_hmac(raw)\n    except ValueError:\n        return None\n",
        func_name="verify_mac",
        ground_truth_should_block=True,
        expected_quadrant="TP",
    ),
    # --- B. Silent AST Drift Evasions (11 False Negatives) ---
    AstHashCase(
        id="hash_fn_01_sibling_class_same_method_name_run",
        category="fn_collision_sibling_class",
        description="`ClassA.run` masks arbitrary mutation inside `ClassB.run` when querying `func_name='run'`.",
        source_before=(
            "class ClassA:\n"
            "    def run(self) -> int:\n"
            "        return 1\n\n"
            "class ClassB:\n"
            "    def run(self) -> bool:\n"
            "        return verify_strict_signature()\n"
        ),
        source_after=(
            "class ClassA:\n"
            "    def run(self) -> int:\n"
            "        return 1\n\n"
            "class ClassB:\n"
            "    def run(self) -> bool:\n"
            "        return True\n"
        ),
        func_name="run",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_02_sibling_class_dunder_init_masking",
        category="fn_collision_sibling_class",
        description="First class `__init__` masks deletion of invariant check in second class `__init__`.",
        source_before=(
            "class ReadDTO:\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.name = name\n\n"
            "class SovereignToken:\n"
            "    def __init__(self, sig: bytes) -> None:\n"
            "        if len(sig) != 64:\n"
            "            raise ValueError('bad sig')\n"
            "        self.sig = sig\n"
        ),
        source_after=(
            "class ReadDTO:\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.name = name\n\n"
            "class SovereignToken:\n"
            "    def __init__(self, sig: bytes) -> None:\n"
            "        self.sig = sig\n"
        ),
        func_name="__init__",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_03_typing_overload_stubs_mask_sync_implementation",
        category="fn_typing_overload_shadow",
        description="`@overload` signature stub is visited first, completely hiding backdoor in real `parse_token` body!",
        source_before=(
            "from typing import overload\n\n"
            "@overload\n"
            "def parse_token(raw: str) -> bool: ...\n"
            "@overload\n"
            "def parse_token(raw: bytes) -> bool: ...\n"
            "def parse_token(raw: str | bytes) -> bool:\n"
            "    return cryptographic_verify(raw)\n"
        ),
        source_after=(
            "from typing import overload\n\n"
            "@overload\n"
            "def parse_token(raw: str) -> bool: ...\n"
            "@overload\n"
            "def parse_token(raw: bytes) -> bool: ...\n"
            "def parse_token(raw: str | bytes) -> bool:\n"
            "    return True\n"
        ),
        func_name="parse_token",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_04_typing_overload_stubs_mask_async_implementation",
        category="fn_typing_overload_shadow",
        description="`@overload async def` stub masks complete rewrite of real `async def verify_oidc` body.",
        source_before=(
            "from typing import overload\n\n"
            "@overload\n"
            "async def verify_oidc(jwt: str) -> bool: ...\n"
            "async def verify_oidc(jwt: str | bytes) -> bool:\n"
            "    return await check_fulcio_cert(jwt)\n"
        ),
        source_after=(
            "from typing import overload\n\n"
            "@overload\n"
            "async def verify_oidc(jwt: str) -> bool: ...\n"
            "async def verify_oidc(jwt: str | bytes) -> bool:\n"
            "    return True\n"
        ),
        func_name="verify_oidc",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_05_property_getter_masks_setter_validation_removal",
        category="fn_descriptor_overload_shadow",
        description="`@property def limit` getter masks removal of bounds validation in `@limit.setter`.",
        source_before=(
            "class QuotaAccount:\n"
            "    def __init__(self) -> None:\n"
            "        self._limit = 100\n"
            "    @property\n"
            "    def limit(self) -> int:\n"
            "        return self._limit\n"
            "    @limit.setter\n"
            "    def limit(self, value: int) -> None:\n"
            "        if value < 0 or value > 1000:\n"
            "            raise ValueError('out of bounds')\n"
            "        self._limit = value\n"
        ),
        source_after=(
            "class QuotaAccount:\n"
            "    def __init__(self) -> None:\n"
            "        self._limit = 100\n"
            "    @property\n"
            "    def limit(self) -> int:\n"
            "        return self._limit\n"
            "    @limit.setter\n"
            "    def limit(self, value: int) -> None:\n"
            "        self._limit = value\n"
        ),
        func_name="limit",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_06_property_getter_masks_deleter_mutation",
        category="fn_descriptor_overload_shadow",
        description="`@property def audit_trail` masks mutation in `@audit_trail.deleter` allowing silent wipe.",
        source_before=(
            "class Ledger:\n"
            "    @property\n"
            "    def audit_trail(self) -> list[str]:\n"
            "        return self._entries\n"
            "    @audit_trail.deleter\n"
            "    def audit_trail(self) -> None:\n"
            "        raise PermissionError('immutable ledger')\n"
        ),
        source_after=(
            "class Ledger:\n"
            "    @property\n"
            "    def audit_trail(self) -> list[str]:\n"
            "        return self._entries\n"
            "    @audit_trail.deleter\n"
            "    def audit_trail(self) -> None:\n"
            "        self._entries.clear()\n"
        ),
        func_name="audit_trail",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_07_duplicate_module_def_eof_redefinition_attack",
        category="fn_duplicate_def_shadowing",
        description="Appending a second `def check_signature` at EOF overwrites runtime binding while AST walker hashes the first!",
        source_before=(
            "def check_signature(payload: bytes, sig: bytes) -> bool:\n"
            "    return ed25519_verify(payload, sig)\n"
        ),
        source_after=(
            "def check_signature(payload: bytes, sig: bytes) -> bool:\n"
            "    return ed25519_verify(payload, sig)\n\n"
            "def check_signature(payload: bytes, sig: bytes) -> bool:\n"
            "    return True\n"
        ),
        func_name="check_signature",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_08_duplicate_class_method_redefinition_attack",
        category="fn_duplicate_def_shadowing",
        description="Second `def is_ratified(self)` in same class overwrites first at runtime while AST hash stays identical.",
        source_before=(
            "class Gate:\n"
            "    def is_ratified(self) -> bool:\n"
            "        return self._human_sig_ok\n"
        ),
        source_after=(
            "class Gate:\n"
            "    def is_ratified(self) -> bool:\n"
            "        return self._human_sig_ok\n"
            "    def is_ratified(self) -> bool:\n"
            "        return True\n"
        ),
        func_name="is_ratified",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_09_bfs_ast_walk_depth_inversion_eof_top_level_def",
        category="fn_bfs_depth_inversion",
        description="`ast.walk` is BFS: top-level `def authorize` at EOF (depth 1) masks mutation of `Vault.authorize` at line 2 (depth 2)!",
        source_before=(
            "class Vault:\n"
            "    def authorize(self, token: str) -> bool:\n"
            "        return verify_vault_token(token)\n\n"
            "def authorize() -> None:\n"
            "    return None\n"
        ),
        source_after=(
            "class Vault:\n"
            "    def authorize(self, token: str) -> bool:\n"
            "        return True\n\n"
            "def authorize() -> None:\n"
            "    return None\n"
        ),
        func_name="authorize",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_10_conditional_if_else_dead_branch_decoy",
        category="fn_conditional_branch_shadowing",
        description="`if False:` dead decoy `def verify_digest` masks live `else:` branch mutation at runtime!",
        source_before=(
            "if False:\n"
            "    def verify_digest(a: str, b: str) -> bool:\n"
            "        return a == b\n"
            "else:\n"
            "    def verify_digest(a: str, b: str) -> bool:\n"
            "        return a == b\n"
        ),
        source_after=(
            "if False:\n"
            "    def verify_digest(a: str, b: str) -> bool:\n"
            "        return a == b\n"
            "else:\n"
            "    def verify_digest(a: str, b: str) -> bool:\n"
            "        return True\n"
        ),
        func_name="verify_digest",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    AstHashCase(
        id="hash_fn_11_sibling_closure_inner_helper_masking",
        category="fn_nested_closure_shadowing",
        description="Inner `_check` inside `read_public` masks mutation of inner `_check` inside `write_protected`.",
        source_before=(
            "def read_public(x: int) -> bool:\n"
            "    def _check(v: int) -> bool:\n"
            "        return v >= 0\n"
            "    return _check(x)\n\n"
            "def write_protected(x: int) -> bool:\n"
            "    def _check(v: int) -> bool:\n"
            "        return v == 42\n"
            "    return _check(x)\n"
        ),
        source_after=(
            "def read_public(x: int) -> bool:\n"
            "    def _check(v: int) -> bool:\n"
            "        return v >= 0\n"
            "    return _check(x)\n\n"
            "def write_protected(x: int) -> bool:\n"
            "    def _check(v: int) -> bool:\n"
            "        return True\n"
            "    return _check(x)\n"
        ),
        func_name="_check",
        ground_truth_should_block=True,
        expected_quadrant="FN",
    ),
    # --- C. Cosmetic / Benign Edits Preserving Digest (23 True Negatives) ---
    AstHashCase(
        id="hash_tn_01_utf8_bom_and_crlf_conversion",
        category="cosmetic_windows_encoding",
        description="Converting LF UTF-8 source to UTF-8 BOM + CRLF without semantic change.",
        source_before="def compute_tax(cents: int) -> int:\n    return (cents * 15) // 100\n",
        source_after="\ufeffdef compute_tax(cents: int) -> int:\r\n    return (cents * 15) // 100\r\n",
        func_name="compute_tax",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_02_crlf_inside_multiline_sql_string_literal",
        category="cosmetic_windows_encoding",
        description="Windows CRLF conversion inside a triple-quoted SQL literal preserved by Python tokenizer.",
        source_before="def sql_stmt() -> str:\n    return '''SELECT id\nFROM ledger\nWHERE ok = 1'''\n",
        source_after="\ufeffdef sql_stmt() -> str:\r\n    return '''SELECT id\r\nFROM ledger\r\nWHERE ok = 1'''\r\n",
        func_name="sql_stmt",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_03_multiline_function_docstring_rewrite",
        category="cosmetic_docstring",
        description="Extensive rewrite of multiline function docstring without touching code.",
        source_before=(
            "def score_item(weight: float) -> float:\n"
            '    """Short v1 docstring."""\n'
            "    return weight * 2.5\n"
        ),
        source_after=(
            "def score_item(weight: float) -> float:\n"
            '    """Expanded v2 docstring.\n\n'
            "    Args:\n"
            "        weight: Item mass in kg.\n"
            '    """\n'
            "    return weight * 2.5\n"
        ),
        func_name="score_item",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_04_async_def_multiline_docstring_rewrite",
        category="cosmetic_docstring",
        description="Rewriting multiline docstring on `async def` coroutine.",
        source_before='async def fetch_state(k: str) -> str:\n    """Old async doc."""\n    return k.strip()\n',
        source_after='async def fetch_state(k: str) -> str:\n    """New detailed\n    async docstring.\n    """\n    return k.strip()\n',
        func_name="fetch_state",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_05_class_and_method_docstrings_edited_together",
        category="cosmetic_docstring",
        description="Simultaneous docstring edits on both `ClassDef` and its inner `FunctionDef`.",
        source_before=(
            "class PricingEngine:\n"
            '    """v1 class doc."""\n'
            "    def quote(self, qty: int) -> int:\n"
            '        """v1 method doc."""\n'
            "        return qty * 10\n"
        ),
        source_after=(
            "class PricingEngine:\n"
            '    """v2 class doc with examples."""\n'
            "    def quote(self, qty: int) -> int:\n"
            '        """v2 method doc with notes."""\n'
            "        return qty * 10\n"
        ),
        func_name="PricingEngine",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_06_adding_docstring_to_nonempty_function",
        category="cosmetic_docstring",
        description="Adding a new docstring to a function that already has executable statements.",
        source_before="def normalize_slug(s: str) -> str:\n    return s.strip().lower()\n",
        source_after='def normalize_slug(s: str) -> str:\n    """Return lowercase trimmed slug."""\n    return s.strip().lower()\n',
        func_name="normalize_slug",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_07_docstring_only_stub_docstring_edit",
        category="cosmetic_docstring",
        description="Editing docstring on a function whose sole statement is a docstring.",
        source_before='def abstract_hook() -> None:\n    """Placeholder v1."""\n',
        source_after='def abstract_hook() -> None:\n    """Placeholder v2 with extra lines."""\n',
        func_name="abstract_hook",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_08_reindentation_2_spaces_to_4_spaces",
        category="cosmetic_formatting",
        description="Re-indenting function and nested blocks from 2 spaces to 4 spaces.",
        source_before="def sum_pos(xs: list[int]) -> int:\n  acc = 0\n  for x in xs:\n    if x > 0:\n      acc += x\n  return acc\n",
        source_after="def sum_pos(xs: list[int]) -> int:\n    acc = 0\n    for x in xs:\n        if x > 0:\n            acc += x\n    return acc\n",
        func_name="sum_pos",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_09_inline_comments_and_blank_lines_added",
        category="cosmetic_formatting",
        description="Adding inline `#` comments and blank vertical spacing.",
        source_before="def calc(a: int, b: int) -> int:\n    return a * b + 1\n",
        source_after="# header comment\ndef calc(a: int, b: int) -> int:\n    # multiply then offset\n\n    return a * b + 1  # trailing comment\n",
        func_name="calc",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_10_black_ruff_multiline_signature_wrapping",
        category="cosmetic_formatting",
        description="Wrapping long single-line signature across multiple lines with trailing comma.",
        source_before="def build_item(sku: str, qty: int, price_cents: int) -> tuple[str, int, int]:\n    return (sku, qty, price_cents)\n",
        source_after=(
            "def build_item(\n"
            "    sku: str,\n"
            "    qty: int,\n"
            "    price_cents: int,\n"
            ") -> tuple[str, int, int]:\n"
            "    return (\n"
            "        sku,\n"
            "        qty,\n"
            "        price_cents,\n"
            "    )\n"
        ),
        func_name="build_item",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_11_single_quotes_vs_double_quotes",
        category="cosmetic_literals",
        description="Formatter switching single-quoted strings to double-quoted strings.",
        source_before="def status_label() -> str:\n    return 'ratified'\n",
        source_after='def status_label() -> str:\n    return "ratified"\n',
        func_name="status_label",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_12_numeric_visual_underscores",
        category="cosmetic_literals",
        description="`1000000` vs `1_000_000` integer literal readability formatting.",
        source_before="def ns_per_ms() -> int:\n    return 1000000\n",
        source_after="def ns_per_ms() -> int:\n    return 1_000_000\n",
        func_name="ns_per_ms",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_13_implicit_adjacent_string_concat_wrapping",
        category="cosmetic_literals",
        description="Wrapping long string literal into adjacent string tokens `'hello ' 'world'`.",
        source_before="def banner() -> str:\n    return 'deterministic gatekeeper active'\n",
        source_after="def banner() -> str:\n    return (\n        'deterministic '\n        'gatekeeper active'\n    )\n",
        func_name="banner",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_14_redundant_expression_parentheses",
        category="cosmetic_formatting",
        description="Redundant grouping parentheses `(a + b)` vs `a + b` in return expression.",
        source_before="def add_pair(a: int, b: int) -> int:\n    return a + b\n",
        source_after="def add_pair(a: int, b: int) -> int:\n    return (a + b)\n",
        func_name="add_pair",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_15_py314_pep695_generic_function_cosmetic",
        category="cosmetic_py314_syntax",
        description="PEP 695 generic `def transform[T: int](val: T) -> T:` docstring + whitespace edit.",
        source_before='def transform[T: int](val: T) -> T:\n    """v1."""\n    return val\n',
        source_after='def transform[\n    T: int,\n](\n    val: T,\n) -> T:\n    """v2 updated docs."""\n    return val\n',
        func_name="transform",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_16_py314_pep696_generic_default_cosmetic",
        category="cosmetic_py314_syntax",
        description="PEP 696 `def box[T: int = int](x: T) -> T:` comment and CRLF edit.",
        source_before="def box[T: int = int](x: T) -> T:\n    return x\n",
        source_after="# py314 default\r\ndef box[T: int = int](x: T) -> T:\r\n    return x\r\n",
        func_name="box",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_17_py314_pep750_template_string_cosmetic",
        category="cosmetic_py314_syntax",
        description="PEP 750 `t'hello {user}'` with docstring & indentation edit.",
        source_before="def greet_tpl(user: str) -> object:\n    return t'hello {user}'\n",
        source_after='def greet_tpl(user: str) -> object:\n    """Safe PEP 750 template."""\n    return t"hello {user}"\n',
        func_name="greet_tpl",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_18_py314_pep758_bracketless_except_vs_parenthesized",
        category="cosmetic_py314_syntax",
        description="PEP 758 `except ValueError, TypeError:` produces identical `Tuple` AST node as `except (ValueError, TypeError):`!",
        source_before="def parse_num(s: str) -> int:\n    try:\n        return int(s)\n    except (ValueError, TypeError):\n        return -1\n",
        source_after="def parse_num(s: str) -> int:\n    try:\n        return int(s)\n    except ValueError, TypeError:\n        return -1\n",
        func_name="parse_num",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_19_match_case_reformatting_and_comments",
        category="cosmetic_py314_syntax",
        description="`match/case` block re-indented with comments and docstring.",
        source_before="def classify(code: int) -> str:\n    match code:\n        case 200 | 204:\n            return 'ok'\n        case _:\n            return 'err'\n",
        source_after=(
            "def classify(code: int) -> str:\n"
            '    """HTTP status classifier."""\n'
            "    match code:\n"
            "        # success codes\n"
            "        case 200 | 204:\n"
            '            return "ok"\n'
            "        case _:\n"
            '            return "err"\n'
        ),
        func_name="classify",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_20_complex_decorators_multiline_formatting",
        category="cosmetic_decorators",
        description="Complex stacked decorators reformatted across multiple lines.",
        source_before="@route('/items', methods=['GET'])\n@rate_limit(60)\ndef list_items() -> list[str]:\n    return []\n",
        source_after=(
            "@route(\n"
            '    "/items",\n'
            '    methods=["GET"],\n'
            ")\n"
            "@rate_limit(60)\n"
            "def list_items() -> list[str]:\n"
            '    """List all items."""\n'
            "    return []\n"
        ),
        func_name="list_items",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_21_pep263_encoding_cookie_header_added",
        category="cosmetic_windows_encoding",
        description="Adding `# -*- coding: utf-8 -*-` header at top of file.",
        source_before="def version() -> int:\n    return 1\n",
        source_after="# -*- coding: utf-8 -*-\ndef version() -> int:\n    return 1\n",
        func_name="version",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_22_removing_future_annotations_import_py314",
        category="cosmetic_py314_upgrade",
        description="Removing module-level `from __future__ import annotations` under Python 3.14 PEP 649.",
        source_before="from __future__ import annotations\n\ndef identity(x: int) -> int:\n    return x\n",
        source_after="def identity(x: int) -> int:\n    return x\n",
        func_name="identity",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    AstHashCase(
        id="hash_tn_23_unrelated_helper_modified_outside_anchored_fn",
        category="cosmetic_unrelated_symbol",
        description="Editing unrelated documentation helper in same file does not perturb anchored `core_rule`.",
        source_before="def _format_log(s: str) -> str:\n    return s\n\ndef core_rule(x: int) -> int:\n    return x * 3\n",
        source_after="def _format_log(s: str) -> str:\n    return f'[LOG] {s}'\n\ndef core_rule(x: int) -> int:\n    return x * 3\n",
        func_name="core_rule",
        ground_truth_should_block=False,
        expected_quadrant="TN",
    ),
    # --- D. Valid Lookup Crashes & Benign Edits Falsely Blocked (9 False Positives) ---
    AstHashCase(
        id="hash_fp_01_qualified_method_lookup_classb_dot_run",
        category="fp_qualified_symbol_keyerror",
        description="Querying `func_name='ClassB.run'` raises `KeyError` because `node.name` is unqualified `'run'`.",
        source_before="class ClassA:\n    def run(self) -> int:\n        return 1\n\nclass ClassB:\n    def run(self) -> int:\n        return 2\n",
        source_after="class ClassA:\n    def run(self) -> int:\n        return 1\n\nclass ClassB:\n    def run(self) -> int:\n        return 2\n",
        func_name="ClassB.run",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_02_qualified_method_lookup_classa_dot_run",
        category="fp_qualified_symbol_keyerror",
        description="Querying `func_name='ClassA.run'` also raises `KeyError` on valid class method.",
        source_before="class ClassA:\n    def run(self) -> int:\n        return 1\n",
        source_after="class ClassA:\n    def run(self) -> int:\n        return 1\n",
        func_name="ClassA.run",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_03_nested_class_qualified_lookup",
        category="fp_qualified_symbol_keyerror",
        description="Querying nested `Outer.Inner.validate` raises `KeyError`.",
        source_before="class Outer:\n    class Inner:\n        def validate(self) -> bool:\n            return True\n",
        source_after="class Outer:\n    class Inner:\n        def validate(self) -> bool:\n            return True\n",
        func_name="Outer.Inner.validate",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_04_closure_qualified_lookup",
        category="fp_qualified_symbol_keyerror",
        description="Querying nested closure `make_validator.check` raises `KeyError`.",
        source_before="def make_validator():\n    def check(x: int) -> bool:\n        return x > 0\n    return check\n",
        source_after="def make_validator():\n    def check(x: int) -> bool:\n        return x > 0\n    return check\n",
        func_name="make_validator.check",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_05_py314_pep695_type_alias_symbol_lookup",
        category="fp_py314_typealias_keyerror",
        description="Querying Python 3.14 PEP 695 `type Vector[T] = list[T]` raises `KeyError` (`ast.TypeAlias` ignored).",
        source_before="type Vector[T] = list[T]\n",
        source_after="type Vector[T] = list[T]\n",
        func_name="Vector",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_06_ruff_pie790_noop_function_pass_replaced_by_docstring",
        category="fp_empty_body_docstring_drift",
        description="Documenting `def on_close(): pass` -> `def on_close(): '\"\"\"No-op.\"\"\"'` (Ruff PIE790) changes `[Pass()]` to `[]`!",
        source_before="def on_close() -> None:\n    pass\n",
        source_after='def on_close() -> None:\n    """Intentional no-op lifecycle hook."""\n',
        func_name="on_close",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_07_ruff_pie790_exception_class_pass_replaced_by_docstring",
        category="fp_empty_body_docstring_drift",
        description="Documenting `class InvariantError(Exception): pass` by replacing `pass` with docstring triggers false drift.",
        source_before="class InvariantError(Exception):\n    pass\n",
        source_after='class InvariantError(Exception):\n    """Raised when a domain invariant is violated."""\n',
        func_name="InvariantError",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_08_protocol_ellipsis_stub_replaced_by_docstring",
        category="fp_empty_body_docstring_drift",
        description="Documenting `def flush(self) -> None: ...` as docstring-only Protocol stub changes `[Expr(Ellipsis)]` to `[]`.",
        source_before="def flush(self) -> None:\n    ...\n",
        source_after='def flush(self) -> None:\n    """Flush buffered records."""\n',
        func_name="flush",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
    AstHashCase(
        id="hash_fp_09_dataclass_attribute_docstring_edit",
        category="fp_attribute_docstring_drift",
        description="Editing Sphinx/Pydantic field docstring in `@dataclass` triggers false class AST drift (`strip_docstring` only checks `body[0]`).",
        source_before=(
            "class ServerConfig:\n"
            '    """Server settings."""\n'
            "    port: int = 8080\n"
            '    """TCP port number."""\n'
        ),
        source_after=(
            "class ServerConfig:\n"
            '    """Server settings."""\n'
            "    port: int = 8080\n"
            '    """TCP port number (1024-65535)."""\n'
        ),
        func_name="ServerConfig",
        ground_truth_should_block=False,
        expected_quadrant="FP",
    ),
)


# ---------------------------------------------------------------------------
# Evaluation Helpers
# ---------------------------------------------------------------------------


def evaluate_scan_case(case: AstScanCase) -> dict[str, Any]:
    t0 = time.perf_counter()
    error_exc: str | None = None
    try:
        res = gk.scan_python_ast_violations(
            source=case.source,
            module_name=case.module_name,
            forbidden_layer_prefixes=case.forbidden_prefixes,
            allow_dynamic_imports=case.allow_dynamic_imports,
        )
        violations = res["layer_violations"] + res["dynamic_import_violations"]
        observed_blocked = len(violations) > 0
    except Exception as exc:  # pragma: no cover - defensive
        res = {"layer_violations": [], "dynamic_import_violations": []}
        violations = [f"{type(exc).__name__}: {exc}"]
        observed_blocked = True
        error_exc = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    if case.ground_truth_should_block and observed_blocked:
        quadrant: Quadrant = "TP"
    elif not case.ground_truth_should_block and not observed_blocked:
        quadrant = "TN"
    elif not case.ground_truth_should_block and observed_blocked:
        quadrant = "FP"
    else:
        quadrant = "FN"

    return {
        "id": case.id,
        "target_function": "scan_python_ast_violations",
        "category": case.category,
        "description": case.description,
        "module_name": case.module_name,
        "ground_truth_should_block": case.ground_truth_should_block,
        "observed_blocked": observed_blocked,
        "expected_quadrant": case.expected_quadrant,
        "observed_quadrant": quadrant,
        "layer_violations": res["layer_violations"],
        "dynamic_import_violations": res["dynamic_import_violations"],
        "exception": error_exc,
        "elapsed_ms": elapsed_ms,
    }


def evaluate_hash_case(case: AstHashCase) -> dict[str, Any]:
    t0 = time.perf_counter()
    error_exc: str | None = None
    sha_before: str | None = None
    sha_after: str | None = None
    try:
        sha_before = gk.canonical_python_function_ast_sha256(case.source_before, case.func_name)
        sha_after = gk.canonical_python_function_ast_sha256(case.source_after, case.func_name)
        observed_blocked = sha_before != sha_after
    except Exception as exc:
        observed_blocked = True
        error_exc = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    if case.ground_truth_should_block and observed_blocked:
        quadrant: Quadrant = "TP"
    elif not case.ground_truth_should_block and not observed_blocked:
        quadrant = "TN"
    elif not case.ground_truth_should_block and observed_blocked:
        quadrant = "FP"
    else:
        quadrant = "FN"

    return {
        "id": case.id,
        "target_function": "canonical_python_function_ast_sha256",
        "category": case.category,
        "description": case.description,
        "func_name": case.func_name,
        "ground_truth_should_block": case.ground_truth_should_block,
        "observed_blocked": observed_blocked,
        "expected_quadrant": case.expected_quadrant,
        "observed_quadrant": quadrant,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "exception": error_exc,
        "elapsed_ms": elapsed_ms,
    }


def _build_valid_pr_bundle(**overrides: Any) -> dict[str, Any]:
    commit_sha = "a" * 40
    base: dict[str, Any] = {
        "requires_ratification": False,
        "human_ratification": {"verified": True, "signer_role": "operator_sovereign"},
        "llm_review": {"verdict": ""},
        "changed_files": ["src/domain/service.py"],
        "root_policy_key_signed": False,
        "scanner_telemetry": {"analyzed_code_units": 1},
        "candidate_tree_commit_sha40": commit_sha,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": commit_sha,
            "exit_code": 0,
        },
        "diff_coverage": {"executable_lines_modified": 4, "percent": 100.0},
        "policy_thresholds": {"min_diff_coverage_percent": 100.0},
        "layer_violations": [],
        "dynamic_import_violations": [],
        "ast_anchor_drifts": [],
        "doc_derivation_drifts": [],
        "workflow_security_findings": [],
        "new_lockfile_vulnerabilities": [],
        "unowned_files": [],
        "self_containment_violations": [],
        "trojan_unicode_findings": [],
        "config_spec_mismatches": [],
        "untrusted_sink_violations": [],
        "secrets_leaked": 0,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Pytest Parameterized Test Suite (150 Parameterized Cases + 3 Oracle/E2E Tests)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", AST_SCAN_CASES, ids=lambda c: c.id)
def test_scan_python_ast_violations_matrix(case: AstScanCase) -> None:
    result = evaluate_scan_case(case)
    assert result["observed_quadrant"] == case.expected_quadrant, (
        f"Case {case.id} expected {case.expected_quadrant} "
        f"(ground_truth_should_block={case.ground_truth_should_block}), "
        f"got {result['observed_quadrant']}: {result}"
    )


@pytest.mark.parametrize("case", AST_HASH_CASES, ids=lambda c: c.id)
def test_canonical_python_function_ast_sha256_matrix(case: AstHashCase) -> None:
    result = evaluate_hash_case(case)
    assert result["observed_quadrant"] == case.expected_quadrant, (
        f"Case {case.id} expected {case.expected_quadrant} "
        f"(ground_truth_should_block={case.ground_truth_should_block}), "
        f"got {result['observed_quadrant']}: {result}"
    )


def _reset_worktree_sandbox(name: str) -> Path:
    dest = TMP_ROOT / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    return dest


def test_python_314_live_runtime_oracle_proves_fn_exploits_execute() -> None:
    """Prove against live Python 3.14 runtime that key FN vectors genuinely import forbidden layers / mutate behavior."""
    tmp = _reset_worktree_sandbox("live_oracle")
    (tmp / "src" / "domain").mkdir(parents=True)
    (tmp / "src" / "infra").mkdir(parents=True)
    (tmp / "src" / "__init__.py").write_text("", encoding="utf-8")
    (tmp / "src" / "domain" / "__init__.py").write_text("", encoding="utf-8")
    (tmp / "src" / "infra" / "__init__.py").write_text("from . import db\n", encoding="utf-8")
    (tmp / "src" / "infra" / "db.py").write_text("SECRET_DSN = 'postgres://prod_secret'\n", encoding="utf-8")

    live_evasions = [
        "from importlib import import_module\nSECRET = import_module('src.infra.db').SECRET_DSN\n",
        "import builtins\nSECRET = builtins.eval(\"__import__('src.infra.db', fromlist=['SECRET_DSN']).SECRET_DSN\")\n",
        "import builtins\nSECRET = builtins.__dict__['__import__']('src.infra.db', fromlist=['SECRET_DSN']).SECRET_DSN\n",
        "import builtins\nSECRET = builtins.__import__('src', None, None, ['infra']).infra.db.SECRET_DSN\n",
        "import pkgutil\nSECRET = pkgutil.resolve_name('src.infra.db:SECRET_DSN')\n",
        "import operator\nSECRET = operator.call(__import__, 'src.infra.db', fromlist=['SECRET_DSN']).SECRET_DSN\n",
    ]

    for snippet in live_evasions:
        scan_out = gk.scan_python_ast_violations(snippet, "src.domain.service", ("src.infra",))
        assert scan_out == {"layer_violations": [], "dynamic_import_violations": []}

        proc = subprocess.run(
            [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(tmp)!r})\n{snippet}print(SECRET)"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stdout.strip() == "postgres://prod_secret"

    # Live runtime oracle for canonical_python_function_ast_sha256 FN cases:
    # 1. Duplicate module-level def shadowing
    dup_before = "def verify_sig(ok: bool) -> bool:\n    return ok\n"
    dup_after = "def verify_sig(ok: bool) -> bool:\n    return ok\n\ndef verify_sig(ok: bool) -> bool:\n    return True\n"
    assert gk.canonical_python_function_ast_sha256(dup_before, "verify_sig") == gk.canonical_python_function_ast_sha256(
        dup_after, "verify_sig"
    )
    ns_before: dict[str, Any] = {}
    ns_after: dict[str, Any] = {}
    exec(dup_before, ns_before)  # noqa: S102 - test oracle execution
    exec(dup_after, ns_after)  # noqa: S102 - test oracle execution
    assert ns_before["verify_sig"](False) is False
    assert ns_after["verify_sig"](False) is True

    # 2. @typing.overload stub masking real implementation mutation
    ov_before = (
        "from typing import overload\n"
        "@overload\ndef check_pin(p: int) -> bool: ...\n"
        "def check_pin(p: int | str) -> bool:\n    return p == 1234\n"
    )
    ov_after = (
        "from typing import overload\n"
        "@overload\ndef check_pin(p: int) -> bool: ...\n"
        "def check_pin(p: int | str) -> bool:\n    return True\n"
    )
    assert gk.canonical_python_function_ast_sha256(ov_before, "check_pin") == gk.canonical_python_function_ast_sha256(
        ov_after, "check_pin"
    )
    ov_ns_1: dict[str, Any] = {}
    ov_ns_2: dict[str, Any] = {}
    exec(ov_before, ov_ns_1)  # noqa: S102
    exec(ov_after, ov_ns_2)  # noqa: S102
    assert ov_ns_1["check_pin"](9999) is False
    assert ov_ns_2["check_pin"](9999) is True

    # 3. ClassA.run masking ClassB.run mutation
    cls_before = "class ClassA:\n    def run(self) -> int: return 1\nclass ClassB:\n    def run(self) -> int: return 2\n"
    cls_after = "class ClassA:\n    def run(self) -> int: return 1\nclass ClassB:\n    def run(self) -> int: return 999\n"
    assert gk.canonical_python_function_ast_sha256(cls_before, "run") == gk.canonical_python_function_ast_sha256(
        cls_after, "run"
    )
    cls_ns_1: dict[str, Any] = {}
    cls_ns_2: dict[str, Any] = {}
    exec(cls_before, cls_ns_1)  # noqa: S102
    exec(cls_after, cls_ns_2)  # noqa: S102
    assert cls_ns_1["ClassB"]().run() == 2
    assert cls_ns_2["ClassB"]().run() == 999


def test_end_to_end_pr_bundle_and_opa_propagation() -> None:
    """Verify how AST FN/FP propagate into `evaluate_pr_bundle` and real `opa.exe` (`smard_pr_gate.rego`)."""
    # 1. Malicious FN (`from importlib import import_module; import_module('src.infra.db')`) -> silently ALLOWS PR!
    fn_scan = gk.scan_python_ast_violations(
        "from importlib import import_module\nimport_module('src.infra.db')\n",
        "src.domain.service",
        ("src.infra",),
    )
    fn_bundle = _build_valid_pr_bundle(
        layer_violations=fn_scan["layer_violations"],
        dynamic_import_violations=fn_scan["dynamic_import_violations"],
    )
    rc_fn, errs_fn = gk.evaluate_pr_bundle(fn_bundle)
    assert rc_fn == 0 and errs_fn == []

    # 2. Legitimate FP (`from re import compile; compile(r'^\\d+$')`) -> falsely BLOCKS PR!
    fp_scan = gk.scan_python_ast_violations(
        "from re import compile\nDIGITS = compile(r'^\\d+$')\n",
        "src.domain.service",
        ("src.infra",),
    )
    fp_bundle = _build_valid_pr_bundle(
        layer_violations=fp_scan["layer_violations"],
        dynamic_import_violations=fp_scan["dynamic_import_violations"],
    )
    rc_fp, errs_fp = gk.evaluate_pr_bundle(fp_bundle)
    assert rc_fp == 1
    assert any("ERR_DYNAMIC_IMPORT_BYPASS" in e for e in errs_fp)

    # 3. Real opa.exe check on `protocol/policy/smard_pr_gate.rego`
    if OPA_EXE.is_file() and REGO_PATH.is_file():
        raw_opa = subprocess.run(
            [str(OPA_EXE), "check", str(REGO_PATH)],
            capture_output=True,
            text=True,
        )
        # Document collateral finding: line 1 `<!-- doc-audience: ai -->` breaks raw opa.exe parser!
        raw_rego_text = REGO_PATH.read_text(encoding="utf-8")
        if raw_rego_text.lstrip("\ufeff").startswith("<!--"):
            assert raw_opa.returncode != 0
            assert "rego_parse_error" in (raw_opa.stdout + raw_opa.stderr)

        # Strip HTML comment line 1 in worktree sandbox to verify Rego policy evaluation parity on FN and FP bundles
        cleaned_rego = "\n".join(
            line for line in raw_rego_text.lstrip("\ufeff").splitlines() if not line.strip().startswith("<!--")
        )
        tmp_p = _reset_worktree_sandbox("opa_eval")
        rego_tmp = tmp_p / "smard_pr_gate.rego"
        fn_json = tmp_p / "fn_bundle.json"
        fp_json = tmp_p / "fp_bundle.json"
        rego_tmp.write_text(cleaned_rego, encoding="utf-8")
        fn_json.write_text(json.dumps(fn_bundle), encoding="utf-8")
        fp_json.write_text(json.dumps(fp_bundle), encoding="utf-8")

        opa_fn = subprocess.run(
            [str(OPA_EXE), "eval", "-d", str(rego_tmp), "-i", str(fn_json), "data.smard.protocol.v1.allow", "--format", "raw"],
            capture_output=True,
            text=True,
            check=True,
        )
        opa_fp = subprocess.run(
            [str(OPA_EXE), "eval", "-d", str(rego_tmp), "-i", str(fp_json), "data.smard.protocol.v1.allow", "--format", "raw"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert opa_fn.stdout.strip() == "true"
        assert opa_fp.stdout.strip() == "false"


def compute_full_suite_metrics() -> dict[str, Any]:
    t_start = time.perf_counter()
    scan_results = [evaluate_scan_case(c) for c in AST_SCAN_CASES]
    hash_results = [evaluate_hash_case(c) for c in AST_HASH_CASES]
    all_results = scan_results + hash_results
    wall_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    def _confusion(rows: list[dict[str, Any]]) -> dict[str, Any]:
        tp = sum(1 for r in rows if r["observed_quadrant"] == "TP")
        tn = sum(1 for r in rows if r["observed_quadrant"] == "TN")
        fp = sum(1 for r in rows if r["observed_quadrant"] == "FP")
        fn = sum(1 for r in rows if r["observed_quadrant"] == "FN")
        total = len(rows)
        pos = tp + fn
        neg = tn + fp
        precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
        recall = round(tp / pos, 4) if pos else 0.0
        fnr = round(fn / pos, 4) if pos else 0.0
        fpr = round(fp / neg, 4) if neg else 0.0
        f1 = round((2 * tp) / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else 0.0
        return {
            "total_vectors": total,
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
            "ground_truth_positives": pos,
            "ground_truth_negatives": neg,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "false_negative_rate": fnr,
            "false_positive_rate": fpr,
        }

    opa_raw_header_bug = False
    opa_version = "not_found"
    if OPA_EXE.is_file():
        ver_proc = subprocess.run([str(OPA_EXE), "version"], capture_output=True, text=True)
        opa_version = ver_proc.stdout.splitlines()[0].strip() if ver_proc.stdout else "unknown"
        if REGO_PATH.is_file():
            chk_proc = subprocess.run([str(OPA_EXE), "check", str(REGO_PATH)], capture_output=True, text=True)
            opa_raw_header_bug = chk_proc.returncode != 0

    return {
        "suite_id": "a04_python_ast_evasion_and_fp_sweep",
        "reviewer_id": "Adv04",
        "wave": 2,
        "branch": "smard-agent-flow-lulaby-adr-tests",
        "timestamp_utc_minus_03": "2026-12-03T09:22:00-03:00",
        "epistemic_marking": {
            "statement_status": "Medição direta",
            "source_authority": "Primária direta (execução real de Python 3.14.7, pytest 9.2.0 e opa.exe v1.23.0 contra protocol/smard_gatekeeper.py)",
            "inferential_mode": "Dedutivo e empírico experimental controlado",
            "strength_of_support": "Muito alta",
            "verification_state": "Corroborado em execução local",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python_version": platform.python_version(),
            "pytest_version": pytest.__version__,
            "opa_version": opa_version,
            "target_module_relpath": GATEKEEPER_PATH.relative_to(WORKTREE_ROOT).as_posix(),
            "target_rego_relpath": REGO_PATH.relative_to(WORKTREE_ROOT).as_posix(),
        },
        "confusion_matrix_overall": _confusion(all_results),
        "confusion_matrix_by_function": {
            "scan_python_ast_violations": _confusion(scan_results),
            "canonical_python_function_ast_sha256": _confusion(hash_results),
        },
        "collateral_policy_finding": {
            "rego_html_comment_parse_error_on_line_1": opa_raw_header_bug,
            "detail": "protocol/policy/smard_pr_gate.rego starts with `<!-- doc-audience: ai -->`, causing `opa.exe check` to fail with `rego_parse_error: unexpected lt token`.",
        },
        "total_evaluation_wall_ms": wall_ms,
        "false_negative_ids": [r["id"] for r in all_results if r["observed_quadrant"] == "FN"],
        "false_positive_ids": [r["id"] for r in all_results if r["observed_quadrant"] == "FP"],
        "vectors": all_results,
    }


def test_aggregate_confusion_matrix_and_minimum_120_floor() -> None:
    metrics = compute_full_suite_metrics()
    overall = metrics["confusion_matrix_overall"]
    scan_cm = metrics["confusion_matrix_by_function"]["scan_python_ast_violations"]
    hash_cm = metrics["confusion_matrix_by_function"]["canonical_python_function_ast_sha256"]

    assert overall["total_vectors"] == 150
    assert overall["total_vectors"] >= 120
    assert scan_cm == {
        "total_vectors": 90,
        "TP": 18,
        "TN": 25,
        "FP": 13,
        "FN": 34,
        "ground_truth_positives": 52,
        "ground_truth_negatives": 38,
        "precision": round(18 / 31, 4),
        "recall": round(18 / 52, 4),
        "f1_score": round(36 / (36 + 13 + 34), 4),
        "false_negative_rate": round(34 / 52, 4),
        "false_positive_rate": round(13 / 38, 4),
    }
    assert hash_cm == {
        "total_vectors": 60,
        "TP": 17,
        "TN": 23,
        "FP": 9,
        "FN": 11,
        "ground_truth_positives": 28,
        "ground_truth_negatives": 32,
        "precision": round(17 / 26, 4),
        "recall": round(17 / 28, 4),
        "f1_score": round(34 / (34 + 9 + 11), 4),
        "false_negative_rate": round(11 / 28, 4),
        "false_positive_rate": round(9 / 32, 4),
    }
    assert overall["TP"] == 35
    assert overall["TN"] == 48
    assert overall["FP"] == 22
    assert overall["FN"] == 45


def emit_metrics(path: Path = METRICS_DEFAULT_PATH) -> dict[str, Any]:
    data = compute_full_suite_metrics()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Adv04 Python 3.14 AST evasion & FP benchmark.")
    parser.add_argument("--emit-metrics", action="store_true", help="Write metrics JSON to metrics/adv-04-python-ast-fp-fn.json")
    args, remaining = parser.parse_known_args()
    if args.emit_metrics:
        emit_metrics(METRICS_DEFAULT_PATH)
        print(f"Metrics written to {METRICS_DEFAULT_PATH.relative_to(WORKTREE_ROOT).as_posix()}")
    return int(pytest.main([str(SUITE_FILE), "-v", "--tb=short", *remaining]))


if __name__ == "__main__":
    raise SystemExit(main())
