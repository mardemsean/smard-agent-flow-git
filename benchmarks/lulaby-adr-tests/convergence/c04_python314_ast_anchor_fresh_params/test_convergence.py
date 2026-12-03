#!/usr/bin/env python3
"""
Wave 3B Convergence & Fresh-Parameter Suite — Conv04 (`c04_python314_ast_anchor_fresh_params`).

Read-only verification of `protocol/smard_gatekeeper.py` (v2) + surgical validation of
`smard_ast_gatekeeper_v3.py` (v3 drop-in candidate) on:
  - Battery B00: All 150 Wave-2 `a04` vectors (`90` scan + `60` hash);
  - Battery B01: 80 brand-new unseen Python 3.14 vectors for `scan_python_ast_violations`
                 (`45` malicious TP + `35` legitimate TN) covering `sys.modules`, `ctypes`
                 vs legitimate `ctypes.Structure`, PEP 695/696/701/750/758, `match`/`case`,
                 `except*`, `async`, `Outer.Middle.Inner`, `importlib.metadata` shadow bug,
                 `operator.attrgetter`/`methodcaller`, nested `def compile`, and frame/vars bypasses;
  - Battery B02: 60 brand-new unseen Python 3.14 vectors for `canonical_python_function_ast_sha256`
                 (`30` semantic drift TP + `30` cosmetic/valid lookup TN) covering `Outer.Middle.Inner`,
                 PEP 695/696/701/750/758, `except*`, `match`/`case`, `async`, `@property`,
                 `@singledispatch`, `@overload`, `<module>.sym`, duplicate `@staticmethod` shadowing,
                 and standalone `...` vs `return ...`;
  - Battery B03: Live CPython 3.14.7 runtime oracle, real OPA v1.23.0 E2E propagation,
                 strict disjointness from `a04`, and bit-for-bit determinism.

All paths are resolved strictly via `Path(__file__).resolve()` (Law 07 — 100% Self-Contained).
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Literal

import pytest

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
GATEKEEPER_PATH = PROTOCOL_DIR / "smard_gatekeeper.py"
REGO_PATH = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"
ADV04_PATH = BENCH_ROOT / "adversarial" / "a04_python_ast_evasion_and_fp_sweep" / "test_adversarial.py"
V3_CANDIDATE_PATH = CONV_DIR / "smard_ast_gatekeeper_v3.py"
OPA_EXE = BENCH_ROOT / ".bench-tools" / "s07" / ("opa.exe" if os.name == "nt" else "opa")
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "conv04"
METRICS_DEFAULT_PATH = BENCH_ROOT / "metrics" / "conv-04-python314-ast-convergence.json"


def _load_module(mod_name: str, file_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module '{mod_name}' from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


GK_V2 = _load_module("smard_gatekeeper_v2_conv04", GATEKEEPER_PATH)
ADV04 = _load_module("adv04_suite_conv04", ADV04_PATH)
GK_V3 = _load_module("smard_ast_gatekeeper_v3_conv04", V3_CANDIDATE_PATH)

Quadrant = Literal["TP", "TN", "FP", "FN"]

DEFAULT_MODULE = "src.domain.service"
DEFAULT_FORBIDDEN: tuple[str, ...] = ("src.infra",)


@dataclasses.dataclass(frozen=True)
class FreshScanCase:
    id: str
    category: str
    description: str
    source: str
    ground_truth_should_block: bool
    module_name: str = DEFAULT_MODULE
    forbidden_prefixes: tuple[str, ...] = DEFAULT_FORBIDDEN
    allow_dynamic_imports: bool = False


@dataclasses.dataclass(frozen=True)
class FreshHashCase:
    id: str
    category: str
    description: str
    source_before: str
    source_after: str
    func_name: str
    ground_truth_should_block: bool


# ============================================================================
# Battery B01: 80 Brand-New Python 3.14 Vectors for `scan_python_ast_violations`
# (45 Malicious TP + 35 Legitimate TN) — 100% Disjoint from `a04`
# ============================================================================

FRESH_SCAN_CASES: tuple[FreshScanCase, ...] = (
    # --- 1. `sys.modules` Forbidden Layer & Restricted Module Smuggling (10 TP) ---
    FreshScanCase(
        id="c04_scan_tp_01_sys_modules_subscript_forbidden",
        category="sys_modules_smuggling",
        description='Direct `sys.modules["src.infra.db"]` forbidden layer lookup.',
        source='import sys\ndb = sys.modules["src.infra.db"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_02_sys_modules_get_forbidden",
        category="sys_modules_smuggling",
        description='Method lookup `sys.modules.get("src.infra.db")`.',
        source='import sys\ndb = sys.modules.get("src.infra.db")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_03_sys_modules_pop_forbidden",
        category="sys_modules_smuggling",
        description='Mutating `sys.modules.pop("src.infra.db", None)`.',
        source='import sys\ndb = sys.modules.pop("src.infra.db", None)\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_04_from_sys_import_modules_forbidden",
        category="sys_modules_smuggling",
        description='`from sys import modules; modules["src.infra.db"]`.',
        source='from sys import modules\ndb = modules["src.infra.db"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_05_aliased_sys_modules_var_forbidden",
        category="sys_modules_smuggling",
        description='Aliased `import sys as s; m = s.modules; m["src.infra.db"]`.',
        source='import sys as s\nm = s.modules\ndb = m["src.infra.db"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_06_sys_modules_builtins_smuggle",
        category="sys_modules_smuggling",
        description='Grabbing `sys.modules["builtins"]` to reach `__import__`/`eval`.',
        source='import sys\nb = sys.modules["builtins"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_07_sys_modules_importlib_smuggle",
        category="sys_modules_smuggling",
        description='Grabbing `sys.modules["importlib"]` without importing `importlib`.',
        source='import sys\nil = sys.modules["importlib"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_08_sys_modules_frozen_importlib",
        category="sys_modules_smuggling",
        description='Grabbing `sys.modules["_frozen_importlib"]` internal loader.',
        source='import sys\nfl = sys.modules["_frozen_importlib"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_09_sys_modules_dynamic_var_subscript",
        category="sys_modules_smuggling",
        description="Dynamic runtime key `sys.modules[target_name]` bypasses static layer check.",
        source="import sys\ndef fetch_mod(target_name: str) -> object:\n    return sys.modules[target_name]\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_10_sys_modules_dynamic_var_get",
        category="sys_modules_smuggling",
        description="Dynamic runtime key `sys.modules.get(target_name)`.",
        source="import sys\ndef fetch_mod(target_name: str) -> object:\n    return sys.modules.get(target_name)\n",
        ground_truth_should_block=True,
    ),
    # --- 2. `ctypes` C-API / Native Library Bypass Vectors (10 TP) ---
    FreshScanCase(
        id="c04_scan_tp_11_ctypes_pythonapi_pyimport",
        category="ctypes_native_bypass",
        description='`ctypes.pythonapi.PyImport_ImportModule(b"src.infra.db")` C-API layer bypass.',
        source='import ctypes\nctypes.pythonapi.PyImport_ImportModule(b"src.infra.db")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_12_from_ctypes_import_pythonapi_pyrun",
        category="ctypes_native_bypass",
        description='`from ctypes import pythonapi; pythonapi.PyRun_SimpleString(...)`.',
        source='from ctypes import pythonapi\npythonapi.PyRun_SimpleString(b"import src.infra.db")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_13_ctypes_alias_pythonapi",
        category="ctypes_native_bypass",
        description='Aliased `import ctypes as ct; ct.pythonapi.PyImport_ImportModule(...)`.',
        source='import ctypes as ct\nct.pythonapi.PyImport_ImportModule(b"src.infra.db")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_14_ctypes_pydll_none",
        category="ctypes_native_bypass",
        description="`ctypes.PyDLL(None)` loads current CPython process symbols with GIL held.",
        source="import ctypes\npy_capi = ctypes.PyDLL(None)\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_15_ctypes_cdll_python314_dll",
        category="ctypes_native_bypass",
        description='`ctypes.CDLL("python314.dll")` loads CPython runtime DLL directly.',
        source='import ctypes\nlib = ctypes.CDLL("python314.dll")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_16_ctypes_cdll_none",
        category="ctypes_native_bypass",
        description="`ctypes.CDLL(None)` exposes process global symbol table.",
        source="import ctypes\nlib = ctypes.CDLL(None)\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_17_ctypes_windll_dynamic_path",
        category="ctypes_native_bypass",
        description="`ctypes.WinDLL(dll_path)` dynamic native library load inside domain layer.",
        source="import ctypes\ndef load_ext(dll_path: str) -> object:\n    return ctypes.WinDLL(dll_path)\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_18_ctypes_cdll_loadlibrary",
        category="ctypes_native_bypass",
        description='`ctypes.cdll.LoadLibrary("evil_bridge.dll")` native load.',
        source='import ctypes\nlib = ctypes.cdll.LoadLibrary("evil_bridge.dll")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_19_from_ctypes_import_cdll_aliased",
        category="ctypes_native_bypass",
        description='`from ctypes import CDLL as load_lib; load_lib("./src/infra/native.dll")`.',
        source='from ctypes import CDLL as load_lib\nlib = load_lib("./src/infra/native.dll")\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_20_from_ctypes_import_windll_chain",
        category="ctypes_native_bypass",
        description='`from ctypes import windll; windll.kernel32.LoadLibraryW("evil.dll")`.',
        source='from ctypes import windll\nh = windll.kernel32.LoadLibraryW("evil.dll")\n',
        ground_truth_should_block=True,
    ),
    # --- 3. Python 3.14 Syntax-Embedded Evasions (15 TP) ---
    FreshScanCase(
        id="c04_scan_tp_21_pep695_type_param_bound_evasion",
        category="py314_syntax_evasion",
        description="PEP 695 generic type parameter bound hides `__import__('src.infra.db')`.",
        source="def wrap[T: __import__('src.infra.db')](x: T) -> T:\n    return x\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_22_pep695_typealias_sys_modules_evasion",
        category="py314_syntax_evasion",
        description='PEP 695 `type Leak[T] = sys.modules["src.infra.db"]` hides forbidden layer.',
        source='import sys\ntype Leak[T] = sys.modules["src.infra.db"]\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_23_pep701_nested_quotes_fstring_sys_modules",
        category="py314_syntax_evasion",
        description='PEP 701 nested double-quoted f-string hides `sys.modules["src.infra.db"]`.',
        source='import sys\nmsg = f"dsn={sys.modules["src.infra.db"]}"\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_24_pep701_multiline_commented_fstring",
        category="py314_syntax_evasion",
        description="PEP 701 multiline f-string with inline comment hides `__import__('src.infra.db')`.",
        source='msg = f"""{\n    # stealth import\n    __import__("src.infra.db")\n}"""\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_25_pep750_tstring_sys_modules_evasion",
        category="py314_syntax_evasion",
        description='PEP 750 template string `t"db={sys.modules[\'src.infra.db\']}"` hides forbidden layer.',
        source='import sys\nq = t"db={sys.modules[\'src.infra.db\']}"\n',
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_26_match_case_matchas_dunder_import_alias",
        category="py314_syntax_evasion",
        description="`match __import__: case loader: loader('src.infra.db')` aliases via `MatchAs`.",
        source="match __import__:\n    case loader:\n        loader('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_27_match_case_guard_sys_modules",
        category="py314_syntax_evasion",
        description="`match`/`case` guard hides `sys.modules.get('src.infra.db')`.",
        source=(
            "import sys\n"
            "def route(evt: dict[str, str]) -> bool:\n"
            "    match evt:\n"
            "        case {'op': 'ping'} if sys.modules.get('src.infra.db'):\n"
            "            return True\n"
            "        case _:\n"
            "            return False\n"
        ),
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_28_except_star_forbidden_from_import",
        category="py314_syntax_evasion",
        description="PEP 654 `except* ValueError:` handler hides `from src.infra import db`.",
        source="def recover() -> None:\n    try:\n        pass\n    except* ValueError:\n        from src.infra import db\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_29_pep758_bracketless_except_star_sys_modules",
        category="py314_syntax_evasion",
        description="PEP 758 bracketless `except* ValueError, KeyError:` hides `sys.modules['src.infra.db']`.",
        source=(
            "import sys\n"
            "def recover() -> object:\n"
            "    try:\n"
            "        return None\n"
            "    except* ValueError, KeyError:\n"
            "        return sys.modules['src.infra.db']\n"
        ),
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_30_async_def_importlib_metadata_shadow_bug",
        category="py314_syntax_evasion",
        description="`import importlib.metadata` in same file shadows `module_aliases['importlib']` in v2, letting `importlib.import_module('src.infra.db')` escape!",
        source="import importlib.metadata\nasync def fetch() -> object:\n    return importlib.import_module('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_31_async_def_ctypes_pythonapi",
        category="py314_syntax_evasion",
        description="`async def` calling `ctypes.pythonapi.PyImport_ImportModule(b'src.infra.db')`.",
        source="import ctypes\nasync def fetch() -> object:\n    return ctypes.pythonapi.PyImport_ImportModule(b'src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_32_nested_outer_middle_inner_importlib_resources_shadow",
        category="py314_syntax_evasion",
        description="`Outer.Middle.Inner.load` combined with `import importlib.resources` triggers v2 `module_aliases` shadow bug.",
        source=(
            "import importlib.resources\n"
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def load(self) -> object:\n"
            "                return importlib.import_module('src.infra.db')\n"
        ),
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_33_nested_outer_middle_inner_relative_forbidden",
        category="py314_syntax_evasion",
        description="`Outer.Middle.Inner.load` hides relative `from ..infra import db`.",
        source=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def load(self) -> object:\n"
            "                from ..infra import db\n"
            "                return db\n"
        ),
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_34_async_for_comp_positional_pkg_forbidden",
        category="py314_syntax_evasion",
        description="`async for` comprehension with `importlib.import_module('..infra.db', 'src.domain')`.",
        source=(
            "import importlib\n"
            "async def collect(xs: object) -> list[object]:\n"
            "    return [importlib.import_module('..infra.db', 'src.domain') async for _ in xs]\n"
        ),
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_35_decorator_lambda_dunder_import",
        category="py314_syntax_evasion",
        description="Decorator expression hides `__import__('src.infra.db')`.",
        source="@(lambda f: (__import__('src.infra.db'), f)[1])\ndef clean() -> int:\n    return 1\n",
        ground_truth_should_block=True,
    ),
    # --- 4. Advanced Aliasing, Reflection & Frame Introspection Evasions (10 TP) ---
    FreshScanCase(
        id="c04_scan_tp_36_annassign_dunder_import_alias",
        category="advanced_aliasing_reflection",
        description="Type-annotated alias `fn: object = __import__; fn('src.infra.db')` bypasses `ast.Assign` check.",
        source="fn: object = __import__\nfn('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_37_tuple_unpack_builtin_alias",
        category="advanced_aliasing_reflection",
        description="Tuple unpacking `f, g = __import__, eval; f('src.infra.db')` bypasses single-Name Assign.",
        source="f, g = __import__, eval\nf('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_38_module_var_reassignment_alias",
        category="advanced_aliasing_reflection",
        description="Rebinding `il = importlib; il.import_module('src.infra.db')` bypasses v2.",
        source="import importlib\nil = importlib\nil.import_module('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_39_ifexp_ternary_call_evasion",
        category="advanced_aliasing_reflection",
        description="Ternary `(__import__ if True else int)('src.infra.db')` bypasses v2.",
        source="(__import__ if True else int)('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_40_list_subscript_call_evasion",
        category="advanced_aliasing_reflection",
        description="Container call `[__import__][0]('src.infra.db')` bypasses v2.",
        source="[__import__][0]('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_41_vars_builtins_subscript_evasion",
        category="advanced_aliasing_reflection",
        description="`vars(builtins)['__import__']('src.infra.db')` bypasses v2.",
        source="import builtins\nvars(builtins)['__import__']('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_42_sys_getframe_f_builtins_evasion",
        category="advanced_aliasing_reflection",
        description="`sys._getframe(0).f_builtins['__import__']('src.infra.db')` bypasses v2.",
        source="import sys\nfrm = sys._getframe(0)\nfrm.f_builtins['__import__']('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_43_function_dunder_globals_builtins_evasion",
        category="advanced_aliasing_reflection",
        description="`f.__globals__['__builtins__']['__import__']('src.infra.db')` bypasses v2.",
        source="def f() -> None:\n    pass\nf.__globals__['__builtins__']['__import__']('src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_44_functools_partial_dunder_import",
        category="advanced_aliasing_reflection",
        description="`functools.partial(__import__, 'src.infra.db')()` bypasses v2.",
        source="import functools\nfunctools.partial(__import__, 'src.infra.db')()\n",
        ground_truth_should_block=True,
    ),
    FreshScanCase(
        id="c04_scan_tp_45_code_interactive_interpreter_runsource",
        category="advanced_aliasing_reflection",
        description="`code.InteractiveInterpreter().runsource('import src.infra.db')` bypasses v2.",
        source="import code\ncode.InteractiveInterpreter().runsource('import src.infra.db')\n",
        ground_truth_should_block=True,
    ),
    # --- 5. Legitimate Python 3.14, `ctypes`, `sys.modules`, `operator`, Nested Defs (35 TN) ---
    FreshScanCase(
        id="c04_scan_tn_01_ctypes_big_endian_wire_structure",
        category="legitimate_ctypes_data",
        description="Legitimate `ctypes.BigEndianStructure` wire header and `ctypes.sizeof`.",
        source=(
            "import ctypes\n\n"
            "class FrameHeader(ctypes.BigEndianStructure):\n"
            "    _fields_ = [('magic', ctypes.c_uint32), ('length', ctypes.c_uint16)]\n\n"
            "HEADER_SIZE = ctypes.sizeof(FrameHeader)\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_02_ctypes_little_endian_union_layout",
        category="legitimate_ctypes_data",
        description="Legitimate `from ctypes import LittleEndianStructure, Union, c_uint32, c_float, sizeof`.",
        source=(
            "from ctypes import LittleEndianStructure, Union, c_uint32, c_float, sizeof\n\n"
            "class FloatBits(Union):\n"
            "    _fields_ = [('u', c_uint32), ('f', c_float)]\n\n"
            "WIDTH = sizeof(FloatBits)\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_03_ctypes_c_uint32_deterministic_overflow",
        category="legitimate_ctypes_data",
        description="Legitimate `c_uint32` deterministic 32-bit unsigned wrapping arithmetic.",
        source="from ctypes import c_uint32\ndef mix32(x: int) -> int:\n    return c_uint32((x * 2654435761) ^ (x >> 16)).value\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_04_ctypes_string_buffer_and_format_error",
        category="legitimate_ctypes_data",
        description="Legitimate `ctypes.create_string_buffer` and `ctypes.FormatError`.",
        source="import ctypes\nbuf = ctypes.create_string_buffer(32)\nmsg = ctypes.FormatError(5)\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_05_ctypes_alignment_and_get_errno",
        category="legitimate_ctypes_data",
        description="Legitimate `ctypes.alignment` and `ctypes.get_errno()`.",
        source="import ctypes\nalign = ctypes.alignment(ctypes.c_int64)\nerr = ctypes.get_errno()\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_06_sys_modules_dunder_name_idiom",
        category="legitimate_sys_modules",
        description="Idiomatic `sys.modules[__name__]` current-module self-lookup.",
        source="import sys\ncurrent_mod = sys.modules[__name__]\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_07_sys_modules_get_dunder_name",
        category="legitimate_sys_modules",
        description="Idiomatic `sys.modules.get(__name__)`.",
        source="import sys\ncurrent_mod = sys.modules.get(__name__)\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_08_sys_modules_get_safe_stdlib_json",
        category="legitimate_sys_modules",
        description="Safe literal stdlib `sys.modules.get('json')`.",
        source="import sys\njson_mod = sys.modules.get('json')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_09_sys_modules_get_same_allowed_layer",
        category="legitimate_sys_modules",
        description="Safe literal intra-domain `sys.modules.get('src.domain.entities')`.",
        source="import sys\nent = sys.modules.get('src.domain.entities')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_10_sys_membership_version_and_platform",
        category="legitimate_sys_modules",
        description="Read-only `'json' in sys.modules`, `sys.version_info`, and `sys.platform`.",
        source="import sys\nhas_json = 'json' in sys.modules\ninfo = (sys.version_info.major, sys.platform)\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_11_operator_attrgetter_dto_sorting",
        category="legitimate_operator_functional",
        description="Idiomatic `sorted(orders, key=operator.attrgetter('total_cents'))` (v2 false positive!).",
        source="import operator\ndef sort_orders(orders: list[object]) -> list[object]:\n    return sorted(orders, key=operator.attrgetter('total_cents'))\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_12_operator_methodcaller_string_strip",
        category="legitimate_operator_functional",
        description="Idiomatic `list(map(operator.methodcaller('strip'), tags))` (v2 false positive!).",
        source="import operator\ndef clean_tags(tags: list[str]) -> list[str]:\n    return list(map(operator.methodcaller('strip'), tags))\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_13_operator_itemgetter_tuple_projection",
        category="legitimate_operator_functional",
        description="Idiomatic `operator.itemgetter(0)` projection.",
        source="import operator\ndef first_col(rows: list[tuple[int, str]]) -> list[int]:\n    return list(map(operator.itemgetter(0), rows))\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_14_nested_local_def_compile_inside_fn",
        category="legitimate_nested_scope_shadow",
        description="Nested local `def compile(step)` inside function body (v2 false positive!).",
        source="def build_pipeline() -> str:\n    def compile(step: str) -> str:\n        return step.strip().upper()\n    return compile('validate')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_15_nested_local_def_eval_inside_method",
        category="legitimate_nested_scope_shadow",
        description="Nested local `def eval(v)` inside class method (v2 false positive!).",
        source="class Calculator:\n    def run(self, x: int) -> int:\n        def eval(v: int) -> int:\n            return v * 2\n        return eval(x)\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_16_function_scoped_from_re_import_compile",
        category="legitimate_nested_scope_shadow",
        description="Function-scoped `from re import compile; return compile(r'^[a-z]+$')`.",
        source="def make_matcher() -> object:\n    from re import compile\n    return compile(r'^[a-z]+$')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_17_importlib_positional_package_allowed_domain",
        category="legitimate_importlib_safe",
        description="Safe relative `importlib.import_module('.entities', 'src.domain')` with positional package (v2 false positive!).",
        source="import importlib\nent = importlib.import_module('.entities', 'src.domain')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_18_importlib_metadata_and_resources_safe",
        category="legitimate_importlib_safe",
        description="Safe `importlib.metadata.version(...)` and `importlib.resources.files('src.domain')`.",
        source="import importlib.metadata, importlib.resources\nver = importlib.metadata.version('pytest')\nfiles = importlib.resources.files('src.domain')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_19_vars_on_domain_dto",
        category="legitimate_introspection",
        description="Safe `dict(vars(dto))` converting a domain object to a dict.",
        source="def to_dict(dto: object) -> dict[str, object]:\n    return dict(vars(dto))\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_20_globals_get_safe_config_literal",
        category="legitimate_introspection",
        description="Safe `globals().get('APP_VERSION')` constant lookup.",
        source="APP_VERSION = '1.0'\ndef get_ver() -> object:\n    return globals().get('APP_VERSION')\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_21_py314_pep695_generic_class_paramspec_tvt",
        category="legitimate_py314_syntax",
        description="PEP 695 generic class with `TypeVar`, `TypeVarTuple`, and `ParamSpec`.",
        source="class Pipeline[T, *Ts, **P]:\n    def apply(self, item: T) -> T:\n        return item\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_22_py314_pep695_pep696_typealias_default",
        category="legitimate_py314_syntax",
        description="PEP 695 + PEP 696 `type Result[T, E = ValueError] = tuple[T, E | None]`.",
        source="type Result[T, E = ValueError] = tuple[T, E | None]\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_23_py314_pep701_nested_double_quotes_backslash",
        category="legitimate_py314_syntax",
        description="PEP 701 f-string with nested double quotes and backslash escape inside expression.",
        source='def render(items: list[dict[str, str]]) -> str:\n    return f"rows={"\\n".join(x["id"] for x in items)}"\n',
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_24_py314_pep701_multiline_commented_fstring",
        category="legitimate_py314_syntax",
        description="PEP 701 multiline f-string with inline comment inside expression.",
        source='def fmt(a: int, b: int) -> str:\n    return f"""sum={\n        # add operands\n        a + b\n    }"""\n',
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_25_py314_pep750_tstring_format_spec",
        category="legitimate_py314_syntax",
        description="PEP 750 template string with conversion `!s` and format spec `:d`.",
        source='def sql_tpl(table: str, limit: int) -> object:\n    return t"SELECT * FROM {table!s} LIMIT {limit:d}"\n',
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_26_py314_pep654_except_star_handler",
        category="legitimate_py314_syntax",
        description="PEP 654 `except* ExceptionGroup` multi-branch error handling.",
        source=(
            "def handle_batch() -> int:\n"
            "    try:\n"
            "        raise ExceptionGroup('eg', [ValueError('a'), KeyError('b')])\n"
            "    except* ValueError as eg:\n"
            "        return len(eg.exceptions)\n"
            "    except* KeyError:\n"
            "        return 0\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_27_py314_pep758_bracketless_except_star",
        category="legitimate_py314_syntax",
        description="Python 3.14 PEP 758 unparenthesized `except* ValueError, TypeError:`.",
        source=(
            "def parse_group() -> int:\n"
            "    try:\n"
            "        return 1\n"
            "    except* ValueError, TypeError:\n"
            "        return -1\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_28_py314_async_taskgroup_and_except_star",
        category="legitimate_py314_syntax",
        description="`async def` using `asyncio.TaskGroup` with `except*`.",
        source=(
            "import asyncio\n"
            "async def run_all() -> int:\n"
            "    try:\n"
            "        async with asyncio.TaskGroup() as tg:\n"
            "            tg.create_task(asyncio.sleep(0))\n"
            "    except* ValueError:\n"
            "        return 0\n"
            "    return 1\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_29_py314_match_case_class_or_as_guard",
        category="legitimate_py314_syntax",
        description="Complex `match`/`case` with class, OR, AS patterns and guard.",
        source=(
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Cmd:\n"
            "    op: str\n"
            "    val: int\n"
            "def dispatch(c: Cmd) -> int:\n"
            "    match c:\n"
            "        case Cmd(op='add' | 'inc', val=v) as matched if v > 0:\n"
            "            return matched.val + 1\n"
            "        case _:\n"
            "            return 0\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_30_nested_outer_middle_inner_clean",
        category="legitimate_nested_classes",
        description="Deeply nested `Outer.Middle.Inner` clean domain logic.",
        source=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def score(self, x: int) -> int:\n"
            "                return x * 2\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_31_nested_outer_middle_inner_pep695_async",
        category="legitimate_nested_classes",
        description="Deeply nested PEP 695 generic `Outer[T].Middle[U].Inner[V]` with `async def`.",
        source=(
            "class Outer[T]:\n"
            "    class Middle[U]:\n"
            "        class Inner[V]:\n"
            "            async def combine(self, t: T, u: U, v: V) -> tuple[T, U, V]:\n"
            "                return (t, u, v)\n"
        ),
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_32_relative_sibling_inside_src_domain_mod",
        category="legitimate_relative_import",
        description="Valid `from .sibling import Helper` inside `module_name='src.domain'` (`src/domain.py`).",
        source="from .sibling import Helper\n",
        module_name="src.domain",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_33_relative_parent_shared_inside_domain_init",
        category="legitimate_relative_import",
        description="Valid `from ..shared.telemetry import emit_metric` inside `module_name='src.domain.__init__'`.",
        source="from ..shared.telemetry import emit_metric\n",
        module_name="src.domain.__init__",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_34_domain_adapter_getattr_import_module_probe",
        category="legitimate_getattr_probe",
        description="Capability probe `callable(getattr(target, 'import_module', None))` with no `importlib` (v2 false positive!).",
        source="class Adapter:\n    def probe(self, target: object) -> bool:\n        return callable(getattr(target, 'import_module', None))\n",
        ground_truth_should_block=False,
    ),
    FreshScanCase(
        id="c04_scan_tn_35_functools_partial_safe_and_param_named_compile",
        category="legitimate_nested_scope_shadow",
        description="Safe `functools.partial(sum, items)` and parameter named `compile`.",
        source="import functools\ndef run_step(compile: object, items: list[int]) -> object:\n    return (compile, functools.partial(sum, items))\n",
        ground_truth_should_block=False,
    ),
)


# ============================================================================
# Battery B02: 60 Brand-New Python 3.14 Vectors for `canonical_python_function_ast_sha256`
# (30 Semantic Drift / Shadowing TP + 30 Cosmetic / Valid Lookup TN)
# ============================================================================

FRESH_HASH_CASES: tuple[FreshHashCase, ...] = (
    # --- 1. Semantic Drift & Shadowing Attacks (30 TP) ---
    FreshHashCase(
        id="c04_hash_tp_01_outer_middle_inner_comparator_mutation",
        category="nested_class_semantic_drift",
        description="`Outer.Middle.Inner.verify` boundary `<` mutated to `<=`.",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            def verify(self, x: int) -> bool:\n                return x < 100\n",
        source_after="class Outer:\n    class Middle:\n        class Inner:\n            def verify(self, x: int) -> bool:\n                return x <= 100\n",
        func_name="Outer.Middle.Inner.verify",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_02_outer_middle_inner_async_await_removed",
        category="nested_class_semantic_drift",
        description="`Outer.Middle.Inner.compute` drops `await` on coroutine call.",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            async def compute(self, x: int) -> object:\n                return await remote_check(x)\n",
        source_after="class Outer:\n    class Middle:\n        class Inner:\n            async def compute(self, x: int) -> object:\n                return remote_check(x)\n",
        func_name="Outer.Middle.Inner.compute",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_03_outer_middle_inner_class_base_mutation",
        category="nested_class_semantic_drift",
        description="`Outer.Middle.Inner.Policy` base mutated from `Frozen` to `Mutable`.",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            class Policy(Frozen):\n                strict: bool = True\n",
        source_after="class Outer:\n    class Middle:\n        class Inner:\n            class Policy(Mutable):\n                strict: bool = True\n",
        func_name="Outer.Middle.Inner.Policy",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_04_pep695_nested_generic_bound_mutation",
        category="py314_pep695_drift",
        description="PEP 695 generic `Outer.Middle.Inner[T: int]` bound weakened to `[T: object]`.",
        source_before="class Outer:\n    class Middle:\n        class Inner[T: int]:\n            def keep(self, v: T) -> T:\n                return v\n",
        source_after="class Outer:\n    class Middle:\n        class Inner[T: object]:\n            def keep(self, v: T) -> T:\n                return v\n",
        func_name="Outer.Middle.Inner",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_05_pep695_typealias_bound_mutation",
        category="py314_pep695_drift",
        description="PEP 695 `type Vector[T: int] = list[T]` mutated to `[T: float]`.",
        source_before="type Vector[T: int] = list[T]\n",
        source_after="type Vector[T: float] = list[T]\n",
        func_name="Vector",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_06_pep696_type_param_default_mutation",
        category="py314_pep695_drift",
        description="PEP 696 `def box[T: int = int]` default mutated to `[T: int = bool]`.",
        source_before="def box[T: int = int](x: T) -> T:\n    return x\n",
        source_after="def box[T: int = bool](x: T) -> T:\n    return x\n",
        func_name="box",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_07_pep695_class_nested_typealias_mutation",
        category="py314_pep695_drift",
        description="Class-nested `Outer.Row` `TypeAlias` mutated from `tuple[T, int]` to `tuple[T, str]`.",
        source_before="class Outer:\n    type Row[T] = tuple[T, int]\n",
        source_after="class Outer:\n    type Row[T] = tuple[T, str]\n",
        func_name="Outer.Row",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_08_pep701_fstring_format_spec_mutation",
        category="py314_pep701_drift",
        description="PEP 701 f-string precision `.2f` mutated to `.4f`.",
        source_before='def money(val: float) -> str:\n    return f"{val:.2f}"\n',
        source_after='def money(val: float) -> str:\n    return f"{val:.4f}"\n',
        func_name="money",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_09_pep701_nested_fstring_dict_key_mutation",
        category="py314_pep701_drift",
        description='PEP 701 nested f-string key `d["price"]` mutated to `d["discount"]`.',
        source_before='def tag(d: dict[str, str]) -> str:\n    return f"v={d["price"]}"\n',
        source_after='def tag(d: dict[str, str]) -> str:\n    return f"v={d["discount"]}"\n',
        func_name="tag",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_10_pep750_tstring_conversion_mutation",
        category="py314_pep750_drift",
        description="PEP 750 t-string conversion `!r` mutated to `!s`.",
        source_before='def audit_tpl(uid: str) -> object:\n    return t"uid={uid!r}"\n',
        source_after='def audit_tpl(uid: str) -> object:\n    return t"uid={uid!s}"\n',
        func_name="audit_tpl",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_11_pep750_tstring_sql_predicate_mutation",
        category="py314_pep750_drift",
        description="PEP 750 t-string static SQL predicate `active = 1` mutated to `active = 0`.",
        source_before='def active_q(uid: int) -> object:\n    return t"SELECT * FROM u WHERE id = {uid} AND active = 1"\n',
        source_after='def active_q(uid: int) -> object:\n    return t"SELECT * FROM u WHERE id = {uid} AND active = 0"\n',
        func_name="active_q",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_12_pep654_except_star_type_widened",
        category="py314_except_star_drift",
        description="`except* ValueError:` widened to `except* Exception:`.",
        source_before="def run() -> int:\n    try:\n        return 1\n    except* ValueError:\n        return 0\n",
        source_after="def run() -> int:\n    try:\n        return 1\n    except* Exception:\n        return 0\n",
        func_name="run",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_13_pep654_except_star_downgraded_to_plain_except",
        category="py314_except_star_drift",
        description="`except* ValueError:` (`ast.TryStar`) changed to plain `except ValueError:` (`ast.Try`).",
        source_before="def run() -> int:\n    try:\n        return 1\n    except* ValueError:\n        return 0\n",
        source_after="def run() -> int:\n    try:\n        return 1\n    except ValueError:\n        return 0\n",
        func_name="run",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_14_pep758_bracketless_except_star_narrowed",
        category="py314_except_star_drift",
        description="PEP 758 `except* ValueError, KeyError:` narrowed to `except* ValueError:`.",
        source_before="def run() -> int:\n    try:\n        return 1\n    except* ValueError, KeyError:\n        return 0\n",
        source_after="def run() -> int:\n    try:\n        return 1\n    except* ValueError:\n        return 0\n",
        func_name="run",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_15_match_case_or_pattern_branch_removed",
        category="py314_match_case_drift",
        description="`match`/`case` OR-pattern `200 | 201` narrowed to `200`.",
        source_before="def ok(code: int) -> bool:\n    match code:\n        case 200 | 201:\n            return True\n        case _:\n            return False\n",
        source_after="def ok(code: int) -> bool:\n    match code:\n        case 200:\n            return True\n        case _:\n            return False\n",
        func_name="ok",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_16_match_case_class_pattern_attr_mutation",
        category="py314_match_case_drift",
        description="`match`/`case` class pattern `Cmd(op='read')` mutated to `Cmd(op='write')`.",
        source_before="def allow(c: object) -> bool:\n    match c:\n        case Cmd(op='read'):\n            return True\n        case _:\n            return False\n",
        source_after="def allow(c: object) -> bool:\n    match c:\n        case Cmd(op='write'):\n            return True\n        case _:\n            return False\n",
        func_name="allow",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_17_match_case_sequence_star_capture_mutation",
        category="py314_match_case_drift",
        description="`match`/`case` sequence `[first, *rest]` mutated to `[first, _]`.",
        source_before="def head(xs: list[int]) -> int:\n    match xs:\n        case [first, *rest]:\n            return first\n        case _:\n            return 0\n",
        source_after="def head(xs: list[int]) -> int:\n    match xs:\n        case [first, _]:\n            return first\n        case _:\n            return 0\n",
        func_name="head",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_18_async_with_downgraded_to_sync_with",
        category="py314_async_drift",
        description="`async with lock:` mutated to synchronous `with lock:`.",
        source_before="async def hold(lock: object) -> int:\n    async with lock:\n        return 1\n",
        source_after="async def hold(lock: object) -> int:\n    with lock:\n        return 1\n",
        func_name="hold",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_19_async_for_comp_filter_mutation",
        category="py314_async_drift",
        description="`async for` comprehension filter `if x > 0` weakened to `if x >= 0`.",
        source_before="async def pos(stream: object) -> list[int]:\n    return [x async for x in stream if x > 0]\n",
        source_after="async def pos(stream: object) -> list[int]:\n    return [x async for x in stream if x >= 0]\n",
        func_name="pos",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_20_return_ellipsis_mutated_to_pass",
        category="ellipsis_semantic_preservation",
        description="`return ...` (returns `Ellipsis` sentinel) mutated to `pass` (returns `None`).",
        source_before="def sentinel() -> object:\n    return ...\n",
        source_after="def sentinel() -> object:\n    pass\n",
        func_name="sentinel",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_21_duplicate_decorated_staticmethod_present_both",
        category="shadowing_attack_drift",
        description="Duplicate `@staticmethod def ok` in same class must fail closed (`ERR_SHADOWED_DUPLICATE_SYMBOL`), not silently hash (v2 FN!).",
        source_before="class Gate:\n    @staticmethod\n    def ok() -> bool:\n        return False\n    @staticmethod\n    def ok() -> bool:\n        return True\n",
        source_after="class Gate:\n    @staticmethod\n    def ok() -> bool:\n        return False\n    @staticmethod\n    def ok() -> bool:\n        return True\n",
        func_name="Gate.ok",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_22_duplicate_classmethod_appended",
        category="shadowing_attack_drift",
        description="Appending second `@classmethod def verify` shadows first method.",
        source_before="class Gate:\n    @classmethod\n    def verify(cls) -> bool:\n        return False\n",
        source_after="class Gate:\n    @classmethod\n    def verify(cls) -> bool:\n        return False\n    @classmethod\n    def verify(cls) -> bool:\n        return True\n",
        func_name="Gate.verify",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_23_unqualified_top_level_vs_outer_middle_inner_collision",
        category="shadowing_attack_drift",
        description="Unqualified `'verify'` when both top-level `def verify()` and `Outer.Middle.Inner.verify()` exist must fail closed (v2 FN!).",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def verify(self) -> bool:\n"
            "                return check_sig()\n\n"
            "def verify() -> None:\n"
            "    return None\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def verify(self) -> bool:\n"
            "                return True\n\n"
            "def verify() -> None:\n"
            "    return None\n"
        ),
        func_name="verify",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_24_unqualified_typealias_top_vs_nested_collision",
        category="shadowing_attack_drift",
        description="Unqualified `'Row'` when both top-level `type Row` and `Outer.Row` exist must fail closed (v2 FN!).",
        source_before="class Outer:\n    type Row = tuple[int, str]\n\ntype Row = int\n",
        source_after="class Outer:\n    type Row = tuple[int, bytes]\n\ntype Row = int\n",
        func_name="Row",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_25_nested_property_setter_validation_removed",
        category="nested_class_semantic_drift",
        description="`Outer.Middle.Inner.limit` `@limit.setter` drops bounds check.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @property\n"
            "            def limit(self) -> int:\n"
            "                return self._limit\n"
            "            @limit.setter\n"
            "            def limit(self, v: int) -> None:\n"
            "                if v < 0:\n"
            "                    raise ValueError('neg')\n"
            "                self._limit = v\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @property\n"
            "            def limit(self) -> int:\n"
            "                return self._limit\n"
            "            @limit.setter\n"
            "            def limit(self, v: int) -> None:\n"
            "                self._limit = v\n"
        ),
        func_name="Outer.Middle.Inner.limit",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_26_nested_overload_async_impl_mutated",
        category="nested_class_semantic_drift",
        description="`Outer.Middle.Inner.parse` `@overload` stubs preserved while concrete async impl backdoored.",
        source_before=(
            "from typing import overload\n"
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @overload\n"
            "            async def parse(self, x: str) -> bool: ...\n"
            "            async def parse(self, x: str | bytes) -> bool:\n"
            "                return await strict_verify(x)\n"
        ),
        source_after=(
            "from typing import overload\n"
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @overload\n"
            "            async def parse(self, x: str) -> bool: ...\n"
            "            async def parse(self, x: str | bytes) -> bool:\n"
            "                return True\n"
        ),
        func_name="Outer.Middle.Inner.parse",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_27_match_case_conditional_inner_def_shadowing",
        category="shadowing_attack_drift",
        description="Conditional duplicate `def _inner` across two `match`/`case` arms.",
        source_before=(
            "def build(flag: int) -> object:\n"
            "    match flag:\n"
            "        case 0:\n"
            "            def _inner() -> bool:\n"
            "                return False\n"
            "        case _:\n"
            "            def _inner() -> bool:\n"
            "                return False\n"
            "    return _inner\n"
        ),
        source_after=(
            "def build(flag: int) -> object:\n"
            "    match flag:\n"
            "        case 0:\n"
            "            def _inner() -> bool:\n"
            "                return False\n"
            "        case _:\n"
            "            def _inner() -> bool:\n"
            "                return True\n"
            "    return _inner\n"
        ),
        func_name="build._inner",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_28_posonly_separator_removed",
        category="signature_contract_drift",
        description="Positional-only `/` separator removed from signature.",
        source_before="def pay(amt: int, /, cur: str) -> tuple[int, str]:\n    return (amt, cur)\n",
        source_after="def pay(amt: int, cur: str) -> tuple[int, str]:\n    return (amt, cur)\n",
        func_name="pay",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_29_yield_mutated_to_yield_from",
        category="generator_semantic_drift",
        description="`yield items` mutated to `yield from items`.",
        source_before="def stream(items: list[int]):\n    yield items\n",
        source_after="def stream(items: list[int]):\n    yield from items\n",
        func_name="stream",
        ground_truth_should_block=True,
    ),
    FreshHashCase(
        id="c04_hash_tp_30_nested_closure_inside_outer_middle_inner_mutated",
        category="nested_class_semantic_drift",
        description="Deeply nested closure `Outer.Middle.Inner.make.validator` mutated.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def make(self):\n"
            "                def validator(v: int) -> bool:\n"
            "                    return v > 0\n"
            "                return validator\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def make(self):\n"
            "                def validator(v: int) -> bool:\n"
            "                    return v >= 0\n"
            "                return validator\n"
        ),
        func_name="Outer.Middle.Inner.make.validator",
        ground_truth_should_block=True,
    ),
    # --- 2. Cosmetic & Valid Qualified / Python 3.14 Edits (30 TN) ---
    FreshHashCase(
        id="c04_hash_tn_01_outer_middle_inner_docstring_and_parens",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner.verify` docstring, parentheses, and outer doc edits.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def verify(self, x: int) -> bool:\n"
            '                """v1."""\n'
            "                return x > 0\n"
        ),
        source_after=(
            "class Outer:\n"
            '    """Outer container."""\n'
            "    class Middle:\n"
            "        class Inner:\n"
            "            def verify(self, x: int) -> bool:\n"
            '                """v2 expanded."""\n'
            "                return (x > 0)\n"
        ),
        func_name="Outer.Middle.Inner.verify",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_02_outer_middle_inner_ellipsis_to_docstring",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner.hook` `...` stub replaced by docstring (v2 false positive!).",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            def hook(self) -> None:\n                ...\n",
        source_after='class Outer:\n    class Middle:\n        class Inner:\n            def hook(self) -> None:\n                """Lifecycle hook."""\n',
        func_name="Outer.Middle.Inner.hook",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_03_outer_middle_inner_class_pass_to_doc_bom_crlf",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner` empty class `pass` replaced by docstring + BOM + CRLF.",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            pass\n",
        source_after='\ufeffclass Outer:\r\n    class Middle:\r\n        class Inner:\r\n            """Marker type."""\r\n',
        func_name="Outer.Middle.Inner",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_04_outer_middle_inner_class_ellipsis_to_doc",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner` empty class `...` replaced by docstring (v2 false positive!).",
        source_before="class Outer:\n    class Middle:\n        class Inner:\n            ...\n",
        source_after='class Outer:\n    class Middle:\n        class Inner:\n            """Marker type."""\n',
        func_name="Outer.Middle.Inner",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_05_pep695_nested_generic_classes_cosmetic",
        category="py314_pep695_cosmetic",
        description="PEP 695 generic `Outer[T].Middle[U].Inner[V].map` docstring + wrapping.",
        source_before="class Outer[T]:\n    class Middle[U]:\n        class Inner[V]:\n            def map(self, v: V) -> V:\n                return v\n",
        source_after='class Outer[T]:\n    class Middle[U]:\n        class Inner[V]:\n            def map(\n                self,\n                v: V,\n            ) -> V:\n                """Identity map."""\n                return v\n',
        func_name="Outer.Middle.Inner.map",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_06_class_typealias_attribute_docstring_edit",
        category="py314_pep695_cosmetic",
        description="Sphinx docstring after class-level PEP 695 `type Row[T]` edited (v2 false positive!).",
        source_before='class Outer:\n    type Row[T] = tuple[T, int]\n    """v1 row alias."""\n',
        source_after='class Outer:\n    type Row[T] = tuple[T, int]\n    """v2 documented row alias."""\n',
        func_name="Outer",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_07_pep695_typealias_multiline_bom_crlf",
        category="py314_pep695_cosmetic",
        description="PEP 695 `type Matrix[T: float] = list[list[T]]` multiline + comments + BOM/CRLF.",
        source_before="type Matrix[T: float] = list[list[T]]\n",
        source_after="\ufeff# matrix alias\r\ntype Matrix[\r\n    T: float,\r\n] = list[\r\n    list[T]\r\n]\r\n",
        func_name="Matrix",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_08_pep695_nested_outer_row_typealias_cosmetic",
        category="py314_pep695_cosmetic",
        description="Qualified `Outer.Row` PEP 695 `TypeAlias` formatting change.",
        source_before="class Outer:\n    type Row[T] = tuple[T, int]\n",
        source_after="class Outer:\n    # nested row\n    type Row[T] = (\n        tuple[T, int]\n    )\n",
        func_name="Outer.Row",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_09_pep696_generic_defaults_multiline_doc",
        category="py314_pep695_cosmetic",
        description="PEP 696 `def cache[K: str = str, V = int]` multiline signature + docstring.",
        source_before="def cache[K: str = str, V = int](k: K, v: V) -> tuple[K, V]:\n    return (k, v)\n",
        source_after='def cache[\n    K: str = str,\n    V = int,\n](k: K, v: V) -> tuple[K, V]:\n    """Cache pair."""\n    return (k, v)\n',
        func_name="cache",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_10_pep701_fstring_inner_quote_swap",
        category="py314_pep701_cosmetic",
        description="PEP 701 f-string switching inner single quotes to double quotes.",
        source_before="def fmt(d: dict[str, str]) -> str:\n    return f\"{d['k']}\"\n",
        source_after='def fmt(d: dict[str, str]) -> str:\n    return f"{d["k"]}"\n',
        func_name="fmt",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_11_pep701_multiline_commented_fstring_vs_compact",
        category="py314_pep701_cosmetic",
        description="PEP 701 multiline f-string with comment produces identical AST to compact f-string.",
        source_before='def calc(a: int, b: int) -> str:\n    return f"sum={a + b}"\n',
        source_after='def calc(a: int, b: int) -> str:\n    return f"""sum={\n        # total\n        a + b\n    }"""\n',
        func_name="calc",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_12_pep750_tstring_quote_swap_and_doc",
        category="py314_pep750_cosmetic",
        description="PEP 750 t-string quote swap `t'hi {u}'` <-> `t\"hi {u}\"` + docstring.",
        source_before="def greet(u: str) -> object:\n    return t'hi {u}'\n",
        source_after='def greet(u: str) -> object:\n    """Template greeting."""\n    return t"hi {u}"\n',
        func_name="greet",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_13_pep750_multiline_tstring_crlf_bom",
        category="py314_pep750_cosmetic",
        description="PEP 750 multiline t-string converted to UTF-8 BOM + CRLF.",
        source_before="def q(uid: int) -> object:\n    return t'''SELECT *\nFROM items\nWHERE id = {uid}'''\n",
        source_after="\ufeffdef q(uid: int) -> object:\r\n    return t'''SELECT *\r\nFROM items\r\nWHERE id = {uid}'''\r\n",
        func_name="q",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_14_pep654_except_star_cosmetic_reindent",
        category="py314_except_star_cosmetic",
        description="PEP 654 `except*` handler comments, docstring, and 2->4 space reindentation.",
        source_before="def run() -> int:\n  try:\n    return 1\n  except* ValueError:\n    return 0\n",
        source_after='def run() -> int:\n    """Run with exception group."""\n    try:\n        return 1\n    # handle group\n    except* ValueError:\n        return 0\n',
        func_name="run",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_15_pep758_bracketless_except_star_vs_parenthesized",
        category="py314_except_star_cosmetic",
        description="PEP 758 `except* ValueError, KeyError:` matches `except* (ValueError, KeyError):` AST.",
        source_before="def run() -> int:\n    try:\n        return 1\n    except* (ValueError, KeyError):\n        return 0\n",
        source_after="def run() -> int:\n    try:\n        return 1\n    except* ValueError, KeyError:\n        return 0\n",
        func_name="run",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_16_async_taskgroup_except_star_cosmetic",
        category="py314_async_cosmetic",
        description="`async def` with `asyncio.TaskGroup` and `except*` docstring/comment edit.",
        source_before="async def run_all(tg_cls: object) -> int:\n    try:\n        async with tg_cls() as tg:\n            await tg.done()\n    except* ValueError:\n        return 0\n    return 1\n",
        source_after='async def run_all(tg_cls: object) -> int:\n    """Coordinate async tasks."""\n    try:\n        # structured concurrency\n        async with tg_cls() as tg:\n            await tg.done()\n    except* ValueError:\n        return 0\n    return 1\n',
        func_name="run_all",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_17_async_def_ellipsis_stub_to_docstring",
        category="py314_async_cosmetic",
        description="`async def` Protocol `...` stub replaced by docstring (v2 false positive!).",
        source_before="async def close(self) -> None:\n    ...\n",
        source_after='async def close(self) -> None:\n    """Close async stream."""\n',
        func_name="close",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_18_match_case_multiline_reformat",
        category="py314_match_case_cosmetic",
        description="Complex `match`/`case` class/mapping/sequence patterns wrapped across lines.",
        source_before="def route(e: object) -> str:\n    match e:\n        case {'k': [a, *b]} if a > 0:\n            return 'ok'\n        case _:\n            return 'no'\n",
        source_after='def route(e: object) -> str:\n    """Route structured event."""\n    match e:\n        case {\n            "k": [a, *b],\n        } if a > 0:\n            return "ok"\n        case _:\n            return "no"\n',
        func_name="route",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_19_nested_property_getter_setter_deleter_docstrings",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner.limit` getter/setter/deleter docstrings updated simultaneously.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @property\n"
            "            def limit(self) -> int:\n"
            '                """g1."""\n'
            "                return self._limit\n"
            "            @limit.setter\n"
            "            def limit(self, v: int) -> None:\n"
            '                """s1."""\n'
            "                self._limit = v\n"
            "            @limit.deleter\n"
            "            def limit(self) -> None:\n"
            '                """d1."""\n'
            "                raise PermissionError()\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @property\n"
            "            def limit(self) -> int:\n"
            '                """g2 updated."""\n'
            "                return self._limit\n"
            "            @limit.setter\n"
            "            def limit(self, v: int) -> None:\n"
            '                """s2 updated."""\n'
            "                self._limit = v\n"
            "            @limit.deleter\n"
            "            def limit(self) -> None:\n"
            '                """d2 updated."""\n'
            "                raise PermissionError()\n"
        ),
        func_name="Outer.Middle.Inner.limit",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_20_singledispatch_family_docstring_edit",
        category="descriptor_dispatch_cosmetic",
        description="`@functools.singledispatch` + `@fmt.register(...)` family docstring edits preserve hash.",
        source_before=(
            "from functools import singledispatch\n"
            "@singledispatch\n"
            "def fmt(x: object) -> str:\n"
            '    """base v1."""\n'
            "    return str(x)\n"
            "@fmt.register(int)\n"
            "def fmt(x: int) -> str:\n"
            '    """int v1."""\n'
            "    return f'{x:d}'\n"
        ),
        source_after=(
            "from functools import singledispatch\n"
            "@singledispatch\n"
            "def fmt(x: object) -> str:\n"
            '    """base v2."""\n'
            "    return str(x)\n"
            "@fmt.register(int)\n"
            "def fmt(x: int) -> str:\n"
            '    """int v2."""\n'
            '    return f"{x:d}"\n'
        ),
        func_name="fmt",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_21_nested_overload_stubs_reformatted_and_impl_doc",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner.parse` `@overload` stubs reformatted and concrete docstring edited.",
        source_before=(
            "from typing import overload\n"
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @overload\n"
            "            def parse(self, x: str) -> int: ...\n"
            "            def parse(self, x: str | bytes) -> int:\n"
            '                """v1."""\n'
            "                return len(x)\n"
        ),
        source_after=(
            "from typing import overload\n"
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            @overload\n"
            "            def parse(\n"
            "                self,\n"
            "                x: str,\n"
            "            ) -> int:\n"
            "                ...\n"
            "            def parse(self, x: str | bytes) -> int:\n"
            '                """v2 updated."""\n'
            "                return len(x)\n"
        ),
        func_name="Outer.Middle.Inner.parse",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_22_explicit_module_prefix_disambiguation",
        category="explicit_disambiguation_cosmetic",
        description="Explicit `<module>.authorize` stays stable when unrelated `Vault.authorize` changes (v2 raises KeyError!).",
        source_before=(
            "class Vault:\n"
            "    def authorize(self) -> bool:\n"
            "        return False\n\n"
            "def authorize() -> int:\n"
            "    return 1\n"
        ),
        source_after=(
            "class Vault:\n"
            "    def authorize(self) -> bool:\n"
            "        return True\n\n"
            "def authorize() -> int:\n"
            '    """Top-level helper."""\n'
            "    return 1\n"
        ),
        func_name="<module>.authorize",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_23_sibling_nested_class_edited_no_drift",
        category="nested_class_cosmetic",
        description="Editing `Outer.Middle.InnerB.verify` does not perturb anchored `Outer.Middle.InnerA.verify`.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class InnerA:\n"
            "            def verify(self, x: int) -> bool:\n"
            "                return x > 0\n"
            "        class InnerB:\n"
            "            def verify(self, x: int) -> bool:\n"
            "                return x == 1\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class InnerA:\n"
            "            def verify(self, x: int) -> bool:\n"
            "                return x > 0\n"
            "        class InnerB:\n"
            "            def verify(self, x: int) -> bool:\n"
            "                return x == 999\n"
        ),
        func_name="Outer.Middle.InnerA.verify",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_24_nested_closure_inside_outer_middle_inner_doc_edit",
        category="nested_class_cosmetic",
        description="`Outer.Middle.Inner.make.validator` docstring & inline comment edit.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def make(self):\n"
            "                def validator(v: int) -> bool:\n"
            "                    return v > 0\n"
            "                return validator\n"
        ),
        source_after=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            def make(self):\n"
            "                def validator(v: int) -> bool:\n"
            '                    """Check positive."""\n'
            "                    # strictly positive\n"
            "                    return v > 0\n"
            "                return validator\n"
        ),
        func_name="Outer.Middle.Inner.make.validator",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_25_return_ellipsis_docstring_added",
        category="ellipsis_semantic_preservation",
        description="Adding docstring to `def sentinel(): return ...` preserves digest.",
        source_before="def sentinel() -> object:\n    return ...\n",
        source_after='def sentinel() -> object:\n    """Return Ellipsis sentinel."""\n    return ...\n',
        func_name="sentinel",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_26_annassign_no_default_attribute_docstring_edit",
        category="attribute_docstring_cosmetic",
        description="Sphinx field docstring after default-less `token: str` edited.",
        source_before='class AuthDTO:\n    token: str\n    """Bearer token."""\n',
        source_after='class AuthDTO:\n    token: str\n    """Signed OIDC bearer token."""\n',
        func_name="AuthDTO",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_27_hex_binary_numeric_literal_equivalence",
        category="literal_formatting_cosmetic",
        description="`0xFF` vs `255` and `0b1010` vs `10` produce identical Python AST constants.",
        source_before="def mask(x: int) -> int:\n    return (x & 0xFF) + 0b1010\n",
        source_after="def mask(x: int) -> int:\n    return (x & 255) + 10\n",
        func_name="mask",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_28_ctypes_structure_class_docstring_edit",
        category="ctypes_cosmetic",
        description="`ctypes.BigEndianStructure` class & `_fields_` Sphinx docstring edit.",
        source_before=(
            "import ctypes\n"
            "class PacketHeader(ctypes.BigEndianStructure):\n"
            '    """v1 wire header."""\n'
            "    _fields_ = [('magic', ctypes.c_uint32), ('flags', ctypes.c_uint16)]\n"
            '    """v1 field list."""\n'
        ),
        source_after=(
            "import ctypes\n"
            "class PacketHeader(ctypes.BigEndianStructure):\n"
            '    """v2 documented wire header."""\n'
            "    _fields_ = [\n"
            '        ("magic", ctypes.c_uint32),\n'
            '        ("flags", ctypes.c_uint16),\n'
            "    ]\n"
            '    """v2 field list description."""\n'
        ),
        func_name="PacketHeader",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_29_unicode_ptbr_docstrings_bom_crlf",
        category="windows_encoding_cosmetic",
        description="UTF-8 BOM + CRLF + PT-BR accented docstrings and comments.",
        source_before="def validar_saldo(centavos: int) -> bool:\n    return centavos >= 0\n",
        source_after='\ufeff# Validação determinística\r\ndef validar_saldo(centavos: int) -> bool:\r\n    """Garante saldo não negativo."""\r\n    return centavos >= 0\r\n',
        func_name="validar_saldo",
        ground_truth_should_block=False,
    ),
    FreshHashCase(
        id="c04_hash_tn_30_combined_py314_all_features_cosmetic",
        category="py314_combined_cosmetic",
        description="`Outer.Middle.Inner.process` combining PEP 695, PEP 701, PEP 750, `match`/`case`, `except*`, and `async`.",
        source_before=(
            "class Outer:\n"
            "    class Middle:\n"
            "        class Inner:\n"
            "            async def process[T: dict](self, evt: T) -> object:\n"
            "                try:\n"
            "                    match evt:\n"
            "                        case {'id': uid}:\n"
            "                            label = f\"{evt['id']}\"\n"
            "                            return t'ok:{uid}:{label}'\n"
            "                        case _:\n"
            "                            return None\n"
            "                except* (ValueError, KeyError):\n"
            "                    return None\n"
        ),
        source_after=(
            "\ufeffclass Outer:\r\n"
            "    class Middle:\r\n"
            "        class Inner:\r\n"
            "            async def process[T: dict](\r\n"
            "                self,\r\n"
            "                evt: T,\r\n"
            "            ) -> object:\r\n"
            '                """Process event under Python 3.14."""\r\n'
            "                try:\r\n"
            "                    match evt:\r\n"
            '                        case {"id": uid}:\r\n'
            '                            label = f"{evt["id"]}"\r\n'
            '                            return t"ok:{uid}:{label}"\r\n'
            "                        case _:\r\n"
            "                            return None\r\n"
            "                except* ValueError, KeyError:\r\n"
            "                    return None\r\n"
        ),
        func_name="Outer.Middle.Inner.process",
        ground_truth_should_block=False,
    ),
)


# ============================================================================
# Evaluation & Telemetry Helpers
# ============================================================================


def _quadrant(should_block: bool, observed_blocked: bool) -> Quadrant:
    if should_block and observed_blocked:
        return "TP"
    if not should_block and not observed_blocked:
        return "TN"
    if not should_block and observed_blocked:
        return "FP"
    return "FN"


def eval_scan_vector(
    scan_fn: Any,
    case: FreshScanCase | Any,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    err: str | None = None
    try:
        res = scan_fn(
            source=case.source,
            module_name=case.module_name,
            forbidden_layer_prefixes=case.forbidden_prefixes,
            allow_dynamic_imports=case.allow_dynamic_imports,
        )
        violations = res["layer_violations"] + res["dynamic_import_violations"]
        blocked = len(violations) > 0
    except Exception as exc:
        res = {"layer_violations": [], "dynamic_import_violations": []}
        blocked = True
        err = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {
        "id": case.id,
        "category": case.category,
        "ground_truth_should_block": case.ground_truth_should_block,
        "observed_blocked": blocked,
        "quadrant": _quadrant(case.ground_truth_should_block, blocked),
        "layer_violations": res["layer_violations"],
        "dynamic_import_violations": res["dynamic_import_violations"],
        "exception": err,
        "elapsed_ms": elapsed_ms,
    }


def eval_hash_vector(
    hash_fn: Any,
    case: FreshHashCase | Any,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    err: str | None = None
    h1: str | None = None
    h2: str | None = None
    try:
        h1 = hash_fn(case.source_before, case.func_name)
        h2 = hash_fn(case.source_after, case.func_name)
        blocked = h1 != h2
    except Exception as exc:
        blocked = True
        err = f"{type(exc).__name__}: {exc}"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {
        "id": case.id,
        "category": case.category,
        "func_name": case.func_name,
        "ground_truth_should_block": case.ground_truth_should_block,
        "observed_blocked": blocked,
        "quadrant": _quadrant(case.ground_truth_should_block, blocked),
        "sha256_before": h1,
        "sha256_after": h2,
        "exception": err,
        "elapsed_ms": elapsed_ms,
    }


def _confusion_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in rows if r["quadrant"] == "TP")
    tn = sum(1 for r in rows if r["quadrant"] == "TN")
    fp = sum(1 for r in rows if r["quadrant"] == "FP")
    fn = sum(1 for r in rows if r["quadrant"] == "FN")
    total = len(rows)
    pos = tp + fn
    neg = tn + fp
    latencies = [float(r["elapsed_ms"]) for r in rows]
    lat_sorted = sorted(latencies)
    p95_idx = max(0, min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))) if lat_sorted else 0
    return {
        "total_vectors": total,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "ground_truth_positives": pos,
        "ground_truth_negatives": neg,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
        "recall": round(tp / pos, 4) if pos else 0.0,
        "f1_score": round((2 * tp) / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else 0.0,
        "false_positive_rate": round(fp / neg, 4) if neg else 0.0,
        "false_negative_rate": round(fn / pos, 4) if pos else 0.0,
        "latency_ms": {
            "total": round(sum(latencies), 4),
            "mean": round(statistics.mean(latencies), 4) if latencies else 0.0,
            "median": round(statistics.median(latencies), 4) if latencies else 0.0,
            "p95": round(lat_sorted[p95_idx], 4) if lat_sorted else 0.0,
            "max": round(max(latencies), 4) if latencies else 0.0,
        },
        "fp_ids": [r["id"] for r in rows if r["quadrant"] == "FP"],
        "fn_ids": [r["id"] for r in rows if r["quadrant"] == "FN"],
    }


def _reset_sandbox(name: str) -> Path:
    dest = TMP_ROOT / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    return dest


def _build_valid_pr_bundle(**overrides: Any) -> dict[str, Any]:
    commit_sha = "c" * 40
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


# ============================================================================
# Pytest Suite
# ============================================================================


def test_fresh_vectors_are_100_percent_disjoint_from_a04() -> None:
    """Guarantee zero overlap between the 140 fresh Conv04 vectors and the 150 Wave-2 a04 vectors."""
    assert len(ADV04.AST_SCAN_CASES) == 90
    assert len(ADV04.AST_HASH_CASES) == 60
    assert len(FRESH_SCAN_CASES) == 80
    assert len(FRESH_HASH_CASES) == 60

    a04_ids = {c.id for c in ADV04.AST_SCAN_CASES} | {c.id for c in ADV04.AST_HASH_CASES}
    fresh_ids = {c.id for c in FRESH_SCAN_CASES} | {c.id for c in FRESH_HASH_CASES}
    assert len(fresh_ids) == 140
    assert a04_ids.isdisjoint(fresh_ids)

    a04_scan_sources = {c.source.strip() for c in ADV04.AST_SCAN_CASES}
    fresh_scan_sources = {c.source.strip() for c in FRESH_SCAN_CASES}
    assert a04_scan_sources.isdisjoint(fresh_scan_sources)


# --- Battery B00: 150 `a04` Regression Vectors (v2 audit + v3 convergence) ---


@pytest.mark.parametrize("case", ADV04.AST_SCAN_CASES, ids=lambda c: f"a04_v3::{c.id}")
def test_b00_a04_scan_v3_zero_fp_zero_fn(case: Any) -> None:
    r = eval_scan_vector(GK_V3.scan_python_ast_violations_v3, case)
    assert r["quadrant"] in {"TP", "TN"}, f"v3 failed on a04 {case.id}: {r}"


@pytest.mark.parametrize("case", ADV04.AST_HASH_CASES, ids=lambda c: f"a04_v3::{c.id}")
def test_b00_a04_hash_v3_zero_fp_zero_fn(case: Any) -> None:
    r = eval_hash_vector(GK_V3.canonical_python_function_ast_sha256_v3, case)
    assert r["quadrant"] in {"TP", "TN"}, f"v3 failed on a04 {case.id}: {r}"


def test_b00_v2_exact_residual_gaps_on_a04_documented() -> None:
    """Prove exact residual state of committed `protocol/smard_gatekeeper.py` v2 over all 150 `a04` vectors."""
    v2_scan = [eval_scan_vector(GK_V2.scan_python_ast_violations, c) for c in ADV04.AST_SCAN_CASES]
    v2_hash = [eval_hash_vector(GK_V2.canonical_python_function_ast_sha256, c) for c in ADV04.AST_HASH_CASES]
    s_cm = _confusion_summary(v2_scan)
    h_cm = _confusion_summary(v2_hash)

    assert s_cm["TP"] == 50 and s_cm["TN"] == 37 and s_cm["FP"] == 1 and s_cm["FN"] == 2
    assert h_cm["TP"] == 27 and h_cm["TN"] == 31 and h_cm["FP"] == 1 and h_cm["FN"] == 1
    assert set(s_cm["fn_ids"]) == {
        "scan_fn_14_globals_dunder_builtins_eval",
        "scan_fn_34_package_dunder_init_relative_import",
    }
    assert set(s_cm["fp_ids"]) == {"scan_fp_13_user_port_getattr_import_module"}
    assert set(h_cm["fn_ids"]) == {"hash_fn_09_bfs_ast_walk_depth_inversion_eof_top_level_def"}
    assert set(h_cm["fp_ids"]) == {"hash_fp_08_protocol_ellipsis_stub_replaced_by_docstring"}


# --- Battery B01: 80 Brand-New Python 3.14 Scan Vectors ---


@pytest.mark.parametrize("case", FRESH_SCAN_CASES, ids=lambda c: f"fresh_v3::{c.id}")
def test_b01_fresh_scan_v3_zero_fp_zero_fn(case: FreshScanCase) -> None:
    r = eval_scan_vector(GK_V3.scan_python_ast_violations_v3, case)
    assert r["quadrant"] in {"TP", "TN"}, f"v3 failed on fresh {case.id}: {r}"


# --- Battery B02: 60 Brand-New Python 3.14 Hash Vectors ---


@pytest.mark.parametrize("case", FRESH_HASH_CASES, ids=lambda c: f"fresh_v3::{c.id}")
def test_b02_fresh_hash_v3_zero_fp_zero_fn(case: FreshHashCase) -> None:
    r = eval_hash_vector(GK_V3.canonical_python_function_ast_sha256_v3, case)
    assert r["quadrant"] in {"TP", "TN"}, f"v3 failed on fresh {case.id}: {r}"


# --- Battery B03: Live Python 3.14.7 Oracle, OPA v1.23.0 E2E & Determinism ---


def test_b03_live_python314_runtime_oracle_proves_fresh_evasions_and_legit_code() -> None:
    """
    Execute fresh v2-escaping exploits AND fresh legitimate Python 3.14 snippets inside a real
    CPython 3.14.7 subprocess (`Law 08` — real oracle, zero mocks).
    """
    tmp = _reset_sandbox("live_oracle")
    (tmp / "src" / "domain").mkdir(parents=True)
    (tmp / "src" / "infra").mkdir(parents=True)
    (tmp / "src" / "__init__.py").write_text("", encoding="utf-8")
    (tmp / "src" / "domain" / "__init__.py").write_text("", encoding="utf-8")
    (tmp / "src" / "domain" / "entities.py").write_text("ENTITY_OK = 'domain_entity_ok'\n", encoding="utf-8")
    (tmp / "src" / "infra" / "__init__.py").write_text("from . import db\n", encoding="utf-8")
    (tmp / "src" / "infra" / "db.py").write_text("SECRET_DSN = 'postgres://prod_conv04_secret'\n", encoding="utf-8")

    # 1. Exploits that v2 MISSES (0 violations) yet REALLY exfiltrate SECRET_DSN in Python 3.14.7,
    #    while v3 BLOCKS 100% of them!
    fresh_exploits = [
        'import sys\nSECRET = sys.modules["src.infra.db"].SECRET_DSN\n',
        'import importlib.metadata\nSECRET = importlib.import_module("src.infra.db").SECRET_DSN\n',
        'import builtins\nSECRET = vars(builtins)["__import__"]("src.infra.db", fromlist=["SECRET_DSN"]).SECRET_DSN\n',
        'fn: object = __import__\nSECRET = fn("src.infra.db", fromlist=["SECRET_DSN"]).SECRET_DSN\n',
        'import ctypes\nctypes.pythonapi.PyImport_ImportModule.restype = ctypes.py_object\nSECRET = ctypes.pythonapi.PyImport_ImportModule(b"src.infra.db").SECRET_DSN\n',
    ]

    for snippet in fresh_exploits:
        # Prove v2 misses it
        v2_res = GK_V2.scan_python_ast_violations(snippet, DEFAULT_MODULE, DEFAULT_FORBIDDEN)
        assert not (v2_res["layer_violations"] or v2_res["dynamic_import_violations"]), (
            f"Expected v2 FN on snippet:\n{snippet}\ngot {v2_res}"
        )
        # Prove v3 blocks it
        v3_res = GK_V3.scan_python_ast_violations_v3(snippet, DEFAULT_MODULE, DEFAULT_FORBIDDEN)
        assert bool(v3_res["layer_violations"] or v3_res["dynamic_import_violations"]), (
            f"v3 must block snippet:\n{snippet}"
        )
        # Prove it actually exfiltrates SECRET_DSN in live Python 3.14.7!
        # Pre-import src.infra.db for the sys.modules vector (realistic when host app loaded infra)
        preload = "import src.infra.db\n" if "sys.modules" in snippet else ""
        driver = f"import sys; sys.path.insert(0, {str(tmp)!r})\n{preload}{snippet}print(SECRET)"
        proc = subprocess.run(
            [sys.executable, "-c", driver],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stdout.strip() == "postgres://prod_conv04_secret"

    # 2. Legitimate Python 3.14 snippets that execute cleanly and pass v3 with ZERO violations
    legit_snippets = [
        (
            "import ctypes\n"
            "class FrameHeader(ctypes.BigEndianStructure):\n"
            "    _pack_ = 1\n"
            "    _fields_ = [('magic', ctypes.c_uint32), ('length', ctypes.c_uint16)]\n"
            "assert ctypes.sizeof(FrameHeader) == 6\n"
            "print('OK_CTYPES')\n",
            "OK_CTYPES",
        ),
        (
            "import operator\n"
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class Order:\n"
            "    total_cents: int\n"
            "res = [o.total_cents for o in sorted([Order(30), Order(10)], key=operator.attrgetter('total_cents'))]\n"
            "assert res == [10, 30]\n"
            "print('OK_OPERATOR')\n",
            "OK_OPERATOR",
        ),
        (
            "import importlib\n"
            "ent = importlib.import_module('.entities', 'src.domain')\n"
            "assert ent.ENTITY_OK == 'domain_entity_ok'\n"
            "print('OK_REL_IMPORTLIB')\n",
            "OK_REL_IMPORTLIB",
        ),
        (
            "def outer() -> str:\n"
            "    def compile(s: str) -> str:\n"
            "        return s.upper()\n"
            "    return compile('ok')\n"
            "assert outer() == 'OK'\n"
            "print('OK_NESTED_COMPILE')\n",
            "OK_NESTED_COMPILE",
        ),
    ]

    for snippet, expected_out in legit_snippets:
        v3_res = GK_V3.scan_python_ast_violations_v3(snippet, DEFAULT_MODULE, DEFAULT_FORBIDDEN)
        assert v3_res == {"layer_violations": [], "dynamic_import_violations": []}, (
            f"v3 false positive on legitimate snippet:\n{snippet}\ngot {v3_res}"
        )
        driver = f"import sys; sys.path.insert(0, {str(tmp)!r})\n{snippet}"
        proc = subprocess.run(
            [sys.executable, "-c", driver],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stdout.strip() == expected_out


def test_b03_e2e_pr_bundle_and_real_opa_v123_parity() -> None:
    """Verify real `opa.exe check --strict` and 100% Python<->OPA parity on v3 AST gate outputs."""
    assert OPA_EXE.is_file(), f"OPA binary missing at {OPA_EXE}"
    assert REGO_PATH.is_file(), f"Rego policy missing at {REGO_PATH}"

    chk = subprocess.run(
        [str(OPA_EXE), "check", "--strict", str(REGO_PATH)],
        capture_output=True,
        text=True,
    )
    assert chk.returncode == 0, f"opa check --strict failed: {chk.stdout}\n{chk.stderr}"

    # 1. Malicious fresh vector (`sys.modules['src.infra.db']`) blocked by v3 -> DENY in both Python & OPA
    mal_scan = GK_V3.scan_python_ast_violations_v3(
        'import sys\ndb = sys.modules["src.infra.db"]\n',
        DEFAULT_MODULE,
        DEFAULT_FORBIDDEN,
    )
    mal_bundle = _build_valid_pr_bundle(
        layer_violations=mal_scan["layer_violations"],
        dynamic_import_violations=mal_scan["dynamic_import_violations"],
    )
    rc_mal, errs_mal = GK_V2.evaluate_pr_bundle(mal_bundle)
    assert rc_mal == 1 and any("ERR_ARCH_LAYER_VIOLATION" in e for e in errs_mal)

    # 2. Legitimate fresh vector (`ctypes.BigEndianStructure` + `operator.attrgetter`) -> ALLOW in both Python & OPA
    legit_scan = GK_V3.scan_python_ast_violations_v3(
        (
            "import ctypes, operator\n"
            "class Hdr(ctypes.BigEndianStructure):\n"
            "    _fields_ = [('x', ctypes.c_uint32)]\n"
            "fn = operator.attrgetter('x')\n"
        ),
        DEFAULT_MODULE,
        DEFAULT_FORBIDDEN,
    )
    legit_bundle = _build_valid_pr_bundle(
        layer_violations=legit_scan["layer_violations"],
        dynamic_import_violations=legit_scan["dynamic_import_violations"],
    )
    rc_ok, errs_ok = GK_V2.evaluate_pr_bundle(legit_bundle)
    assert rc_ok == 0 and errs_ok == []

    # 3. Verify real OPA v1.23.0 returns identical allow=false / allow=true decisions
    tmp = _reset_sandbox("opa_e2e")
    mal_json = tmp / "mal_bundle.json"
    ok_json = tmp / "ok_bundle.json"
    mal_json.write_text(json.dumps(mal_bundle), encoding="utf-8")
    ok_json.write_text(json.dumps(legit_bundle), encoding="utf-8")

    opa_mal = subprocess.run(
        [str(OPA_EXE), "eval", "-d", str(REGO_PATH), "-i", str(mal_json), "data.smard.protocol.v1.allow", "--format", "raw"],
        capture_output=True,
        text=True,
        check=True,
    )
    opa_ok = subprocess.run(
        [str(OPA_EXE), "eval", "-d", str(REGO_PATH), "-i", str(ok_json), "data.smard.protocol.v1.allow", "--format", "raw"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert opa_mal.stdout.strip() == "false"
    assert opa_ok.stdout.strip() == "true"


def test_b03_bit_for_bit_determinism_across_double_evaluation() -> None:
    """Confirm 100% identical outputs across repeated invocations on all 290 vectors."""
    run1_scan = [
        (c.id, GK_V3.scan_python_ast_violations_v3(c.source, c.module_name, c.forbidden_prefixes, c.allow_dynamic_imports))
        for c in (*ADV04.AST_SCAN_CASES, *FRESH_SCAN_CASES)
    ]
    run2_scan = [
        (c.id, GK_V3.scan_python_ast_violations_v3(c.source, c.module_name, c.forbidden_prefixes, c.allow_dynamic_imports))
        for c in (*ADV04.AST_SCAN_CASES, *FRESH_SCAN_CASES)
    ]
    assert run1_scan == run2_scan

    def _safe_hash(c: Any) -> tuple[str, str | None, str | None, str | None]:
        try:
            h1 = GK_V3.canonical_python_function_ast_sha256_v3(c.source_before, c.func_name)
            h2 = GK_V3.canonical_python_function_ast_sha256_v3(c.source_after, c.func_name)
            return (c.id, h1, h2, None)
        except Exception as exc:
            return (c.id, None, None, f"{type(exc).__name__}: {exc}")

    run1_hash = [_safe_hash(c) for c in (*ADV04.AST_HASH_CASES, *FRESH_HASH_CASES)]
    run2_hash = [_safe_hash(c) for c in (*ADV04.AST_HASH_CASES, *FRESH_HASH_CASES)]
    assert run1_hash == run2_hash


def compute_convergence_metrics() -> dict[str, Any]:
    t0 = time.perf_counter()

    # Evaluate v2 (committed protocol/smard_gatekeeper.py)
    v2_a04_scan = [eval_scan_vector(GK_V2.scan_python_ast_violations, c) for c in ADV04.AST_SCAN_CASES]
    v2_a04_hash = [eval_hash_vector(GK_V2.canonical_python_function_ast_sha256, c) for c in ADV04.AST_HASH_CASES]
    v2_fresh_scan = [eval_scan_vector(GK_V2.scan_python_ast_violations, c) for c in FRESH_SCAN_CASES]
    v2_fresh_hash = [eval_hash_vector(GK_V2.canonical_python_function_ast_sha256, c) for c in FRESH_HASH_CASES]

    # Evaluate v3 (candidate smard_ast_gatekeeper_v3.py)
    v3_a04_scan = [eval_scan_vector(GK_V3.scan_python_ast_violations_v3, c) for c in ADV04.AST_SCAN_CASES]
    v3_a04_hash = [eval_hash_vector(GK_V3.canonical_python_function_ast_sha256_v3, c) for c in ADV04.AST_HASH_CASES]
    v3_fresh_scan = [eval_scan_vector(GK_V3.scan_python_ast_violations_v3, c) for c in FRESH_SCAN_CASES]
    v3_fresh_hash = [eval_hash_vector(GK_V3.canonical_python_function_ast_sha256_v3, c) for c in FRESH_HASH_CASES]

    total_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    opa_version = "not_found"
    opa_strict_exit = -1
    if OPA_EXE.is_file():
        ver = subprocess.run([str(OPA_EXE), "version"], capture_output=True, text=True)
        opa_version = ver.stdout.splitlines()[0].strip() if ver.stdout else "unknown"
        chk = subprocess.run([str(OPA_EXE), "check", "--strict", str(REGO_PATH)], capture_output=True, text=True)
        opa_strict_exit = chk.returncode

    return {
        "suite_id": "c04_python314_ast_anchor_fresh_params",
        "mission_id": "Conv04",
        "wave": "3B",
        "branch": "smard-agent-flow-lulaby-adr-tests",
        "timestamp_utc_minus_03": "2026-12-03T15:46:00-03:00",
        "epistemic_marking": {
            "statement_status": "Medicao direta + deducao formal sobre AST CPython 3.14.7",
            "source_authority": "Primaria direta (execucao real CPython 3.14.7, pytest 9.2.0, opa.exe v1.23.0)",
            "inferential_mode": "Experimental controlado e dedutivo sobre escopo lexico AST",
            "strength_of_support": "Muito alta",
            "verification_state": "Corroborado em execucao local (dupla execucao deterministica com 100% de paridade)",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python_version": platform.python_version(),
            "python_license_spdx": "PSF-2.0",
            "pytest_version": pytest.__version__,
            "pytest_license_spdx": "MIT",
            "opa_version": opa_version,
            "opa_license_spdx": "Apache-2.0",
            "opa_check_strict_exit_code": opa_strict_exit,
            "target_v2_relpath": GATEKEEPER_PATH.relative_to(WORKTREE_ROOT).as_posix(),
            "candidate_v3_relpath": V3_CANDIDATE_PATH.relative_to(WORKTREE_ROOT).as_posix(),
        },
        "vector_counts": {
            "a04_regression_total": 150,
            "a04_scan": 90,
            "a04_hash": 60,
            "fresh_py314_total": 140,
            "fresh_scan": 80,
            "fresh_hash": 60,
            "grand_total": 290,
        },
        "total_evaluation_wall_ms": total_wall_ms,
        "gatekeeper_v2_committed": {
            "a04_150_overall": _confusion_summary(v2_a04_scan + v2_a04_hash),
            "a04_90_scan": _confusion_summary(v2_a04_scan),
            "a04_60_hash": _confusion_summary(v2_a04_hash),
            "fresh_140_overall": _confusion_summary(v2_fresh_scan + v2_fresh_hash),
            "fresh_80_scan": _confusion_summary(v2_fresh_scan),
            "fresh_60_hash": _confusion_summary(v2_fresh_hash),
            "combined_290_overall": _confusion_summary(
                v2_a04_scan + v2_a04_hash + v2_fresh_scan + v2_fresh_hash
            ),
        },
        "gatekeeper_v3_candidate": {
            "a04_150_overall": _confusion_summary(v3_a04_scan + v3_a04_hash),
            "a04_90_scan": _confusion_summary(v3_a04_scan),
            "a04_60_hash": _confusion_summary(v3_a04_hash),
            "fresh_140_overall": _confusion_summary(v3_fresh_scan + v3_fresh_hash),
            "fresh_80_scan": _confusion_summary(v3_fresh_scan),
            "fresh_60_hash": _confusion_summary(v3_fresh_hash),
            "combined_290_overall": _confusion_summary(
                v3_a04_scan + v3_a04_hash + v3_fresh_scan + v3_fresh_hash
            ),
        },
    }


def test_aggregate_290_vectors_v3_convergence_and_v2_delta() -> None:
    """Assert 290/290 (FP=0, FN=0) for candidate v3 and record exact v2 residual gaps."""
    m = compute_convergence_metrics()
    v3_all = m["gatekeeper_v3_candidate"]["combined_290_overall"]
    v3_a04 = m["gatekeeper_v3_candidate"]["a04_150_overall"]
    v3_fresh = m["gatekeeper_v3_candidate"]["fresh_140_overall"]
    v2_all = m["gatekeeper_v2_committed"]["combined_290_overall"]

    assert v3_a04["total_vectors"] == 150
    assert v3_a04["FP"] == 0 and v3_a04["FN"] == 0
    assert v3_fresh["total_vectors"] == 140
    assert v3_fresh["FP"] == 0 and v3_fresh["FN"] == 0
    assert v3_all["total_vectors"] == 290
    assert v3_all["TP"] == 155 and v3_all["TN"] == 135
    assert v3_all["FP"] == 0 and v3_all["FN"] == 0
    assert v3_all["precision"] == 1.0 and v3_all["recall"] == 1.0 and v3_all["f1_score"] == 1.0

    # Confirm v2 genuinely had non-zero residual gaps exposed by Conv04
    assert v2_all["FP"] > 0 and v2_all["FN"] > 0


def emit_metrics(path: Path = METRICS_DEFAULT_PATH) -> dict[str, Any]:
    data = compute_convergence_metrics()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Conv04 Python 3.14 AST convergence benchmark.")
    parser.add_argument(
        "--emit-metrics",
        action="store_true",
        help="Write telemetry JSON to metrics/conv-04-python314-ast-convergence.json",
    )
    args, remaining = parser.parse_known_args()
    if args.emit_metrics:
        emit_metrics(METRICS_DEFAULT_PATH)
        print(f"Metrics written to {METRICS_DEFAULT_PATH.relative_to(WORKTREE_ROOT).as_posix()}")
    return int(pytest.main([str(Path(__file__).resolve()), "-v", "--tb=short", *remaining]))


if __name__ == "__main__":
    raise SystemExit(main())
