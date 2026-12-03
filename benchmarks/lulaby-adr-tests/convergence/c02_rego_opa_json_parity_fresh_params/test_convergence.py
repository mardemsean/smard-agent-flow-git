#!/usr/bin/env python3
"""Wave 3B Convergence & Fresh-Parameter Parity Suite (`c02_rego_opa_json_parity_fresh_params`).

Confronts unmodified `protocol/smard_gatekeeper.py` v2 (`strict_loads_json_bytes`, `evaluate_pr_bundle`,
and CLI `verify-bundle`) against real `OPA v1.23.0` (`opa.exe`) over unmodified
`protocol/policy/smard_pr_gate.rego` v2 across:
  1. Static strict compilation audit (`opa.exe check --strict protocol/policy/smard_pr_gate.rego`);
  2. All 240 scenarios from Wave 2 `Adv02` (both raw v1 wire/object corpus and v2-schema-aligned projection);
  3. 150 brand-new parameterized boundary & multi-invariant bundles (`C02_001`..`C02_150`) covering:
     - `diff_coverage.percent` at `79.9999999999999`, `80.0`, `99.9999999999999`, `100.0001`, `-0.0`, subnormals;
     - IEEE-754 float overflow `1e309` / `-1e309` and integers beyond float64 precision (`2^53 + 1`, `2^64 + 1`);
     - Unpaired UTF-16 surrogate escapes (`\\uD800`, `\\uDFFF`, reversed `\\uDC00\\uD800`) and raw CESU-8 bytes;
     - 3-level nested duplicate JSON keys (including Unicode-escaped duplicate keys);
     - Heterogeneous `changed_files` arrays, Unicode ligatures (`\\ufb00`..`\\ufb04`), Win32 superscripts;
     - Simultaneous multi-invariant mutations spanning `Art. 3` through `Art. 9`;
     - Wave 3B novel probes isolating OPA v1.23.0 virtual-cache memoization poisoning (`0 == 0.0` / `-0.0` / `18 == 18.0`)
       and `smard_pr_gate.rego:211` raw-backtick RE2 `\\uXXXX` runtime builtin failure.

All paths are resolved strictly via `Path(__file__).resolve()` inside the self-contained worktree.
Zero mocks: every OPA verdict and millisecond latency comes from the real `opa.exe` v1.23.0 binary.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
GATEKEEPER_PY = PROTOCOL_DIR / "smard_gatekeeper.py"
REGO_DISK_PATH = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"
ADV02_SUITE_PY = BENCH_ROOT / "adversarial" / "a02_json_coercion_nan_opa_parity" / "test_adversarial.py"
CAPABILITIES_HERMETIC_PATH = (
    BENCH_ROOT / "suites" / "s07_pr_policy_opa_conftest_diffcover_osv" / "capabilities_hermetic.json"
)
METRICS_OUT_PATH = BENCH_ROOT / "metrics" / "conv-02-rego-opa-parity-convergence.json"
# Scratch area is git-ignored (`benchmarks/lulaby-adr-tests/.gitignore` -> `.tmp_runs/`).
TMP_RUNS_DIR = BENCH_ROOT / ".tmp_runs" / "c02_rego_opa_json_parity_fresh_params"


def _mk_scratch_dir(prefix: str) -> Path:
    TMP_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(TMP_RUNS_DIR)))

if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import smard_gatekeeper as gk  # noqa: E402
import smard_json_parity_v2_1_proposal as v21  # noqa: E402

VIOLATION_LIST_KEYS: tuple[str, ...] = (
    "layer_violations",
    "dynamic_import_violations",
    "ast_anchor_drifts",
    "doc_derivation_drifts",
    "workflow_security_findings",
    "new_lockfile_vulnerabilities",
    "unowned_files",
    "self_containment_violations",
    "trojan_unicode_findings",
    "config_spec_mismatches",
    "untrusted_sink_violations",
)


def _rmtree_ntfs_safe(target: Path) -> None:
    def _onexc(func: Callable[..., Any], fpath: str, _exc: BaseException) -> None:
        os.chmod(fpath, stat.S_IWRITE)
        func(fpath)

    if target.exists():
        shutil.rmtree(target, onexc=_onexc)


def resolve_opa_binary() -> Path:
    """Resolve the isolated OPA v1.23.0 binary inside `.bench-tools`."""
    candidates = (
        BENCH_ROOT / ".bench-tools" / "s07" / "opa.exe",
        BENCH_ROOT / ".bench-tools" / "adv02" / "opa.exe",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError("opa.exe v1.23.0 not found under benchmarks/lulaby-adr-tests/.bench-tools/")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _scrub_paths(text: str) -> str:
    wt_fwd = str(WORKTREE_ROOT).replace("\\", "/")
    wt_bwd = str(WORKTREE_ROOT)
    wt_json = wt_bwd.replace("\\", "\\\\")
    out = text.replace(wt_json, "<worktree>").replace(wt_bwd, "<worktree>").replace(wt_fwd, "<worktree>")
    return out


def load_adv02_module() -> Any:
    """Load read-only Adv02 module dynamically via Path(__file__).resolve()."""
    spec = importlib.util.spec_from_file_location("adv02_readonly_module", str(ADV02_SUITE_PY))
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load Adv02 test_adversarial.py module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def make_v2_ratified_bundle() -> dict[str, Any]:
    """Canonical valid ratified PR bundle satisfying v2 schema in Python and Rego."""
    sha = "c" * 40
    base: dict[str, Any] = {
        "requires_ratification": True,
        "human_ratification": {
            "verified": True,
            "signer_role": "operator_sovereign",
        },
        "llm_review": {"verdict": "LGTM", "treated_as_approval": False},
        "changed_files": ["src/domain/ledger.py", "tests/test_ledger.py"],
        "root_policy_key_signed": False,
        "scanner_telemetry": {"analyzed_code_units": 36},
        "candidate_tree_commit_sha40": sha,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": sha,
            "exit_code": 0,
        },
        "diff_coverage": {
            "executable_lines_modified": 24,
            "percent": 100.0,
        },
        "policy_thresholds": {
            "min_diff_coverage_percent": 100.0,
        },
        "secrets_leaked": 0,
    }
    for k in VIOLATION_LIST_KEYS:
        base[k] = []
    return base


def make_v2_doc_bundle() -> dict[str, Any]:
    """Canonical valid non-material documentation PR bundle under v2 schema."""
    b = make_v2_ratified_bundle()
    b["requires_ratification"] = False
    b["human_ratification"] = {"verified": False}
    b["llm_review"] = {"verdict": ""}
    b["changed_files"] = ["docs/architecture_notes.md"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    return b


@dataclass(frozen=True)
class ConvergenceVector:
    id: str
    family: str
    description: str
    expected_verdict: str  # "ALLOW" or "DENY"
    raw_bytes: bytes
    verify_cli_subprocess: bool = False


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def build_150_fresh_vectors() -> list[ConvergenceVector]:
    """Construct exactly 150 novel parameterized PR bundles never seen in Wave 1 or Wave 2."""
    vecs: list[ConvergenceVector] = []

    def add_obj(vid: str, fam: str, desc: str, expected: str, obj: Any, cli: bool = False) -> None:
        vecs.append(ConvergenceVector(vid, fam, desc, expected, _json_bytes(obj), cli))

    def add_raw(vid: str, fam: str, desc: str, expected: str, raw: bytes, cli: bool = True) -> None:
        vecs.append(ConvergenceVector(vid, fam, desc, expected, raw, cli))

    # =========================================================================
    # CF01: Fresh Legitimate Boundaries under v2 Contract (25 bundles, ALLOW)
    # =========================================================================
    cf01 = "CF01_fresh_legitimate_v2_boundaries"

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 80.0}
    b["diff_coverage"] = {"executable_lines_modified": 25, "percent": 80.0}
    add_obj("C02_001_root_signed_80_0_exact_threshold", cf01, "Root-signed 80.0% threshold with exact 80.0% diff coverage", "ALLOW", b)

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 80.0}
    b["diff_coverage"] = {"executable_lines_modified": 25, "percent": 80.0000000000001}
    add_obj("C02_002_root_signed_80_plus_ulp", cf01, "Root-signed 80.0% threshold with 80.0000000000001% coverage", "ALLOW", b)

    b = make_v2_doc_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 0.0}
    raw_neg0_pct = json.dumps(b).replace('"percent": 0.0', '"percent": -0.0').encode("utf-8")
    add_raw("C02_003_neg_zero_float_in_diff_percent_0lines", cf01, "-0.0 float in diff_coverage.percent with 0 modified lines", "ALLOW", raw_neg0_pct)

    b = make_v2_doc_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 0.0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 5e-324}
    add_obj("C02_004_subnormal_min_positive_5e_neg324_percent", cf01, "IEEE-754 subnormal 5e-324 in diff_coverage.percent (0 exec lines)", "ALLOW", b)

    b = make_v2_doc_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 2.2250738585072014e-308}
    add_obj("C02_005_min_normal_float_percent_0lines", cf01, "IEEE-754 DBL_MIN in diff_coverage.percent (0 exec lines)", "ALLOW", b)

    large_int_allow_cases = [
        ("C02_006_units_2pow53_minus_1", "analyzed_code_units", (2**53) - 1, cf01),
        ("C02_007_units_2pow53_exact", "analyzed_code_units", 2**53, cf01),
        ("C02_008_units_2pow53_plus_1", "analyzed_code_units", (2**53) + 1, cf01),
        ("C02_009_exec_lines_2pow53_plus_1", "executable_lines_modified", (2**53) + 1, cf01),
        ("C02_010_units_int64_max", "analyzed_code_units", (2**63) - 1, cf01),
        # R6 residual defect in protocol/* v2: OPA v1.23.0 round(2^64+1) == 2^64 != 2^64+1 -> DENY vs Python ALLOW
        ("C02_011_units_uint64_plus_2", "analyzed_code_units", (2**64) + 1, "CF06_wave3b_residual_defect_probes"),
    ]
    for vid, field, big_val, fam in large_int_allow_cases:
        b = make_v2_ratified_bundle()
        if field == "analyzed_code_units":
            b["scanner_telemetry"]["analyzed_code_units"] = big_val
        else:
            b["diff_coverage"]["executable_lines_modified"] = big_val
        add_obj(vid, fam, f"Exact integer {field}={big_val} beyond float64 precision", "ALLOW", b)

    b = make_v2_ratified_bundle()
    b["changed_files"] = ["src/new_domain/__init__.py"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0, "all_changed_code_files_trivial_init": True}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj("C02_012_trivial_init_py_exempt_zero_units", cf01, "Single trivial __init__.py with v2 exemption flag", "ALLOW", b)

    b = make_v2_ratified_bundle()
    b["changed_files"] = ["src/pkg_a/__init__.py", "src/pkg_b/sub/__init__.py"]
    b["scanner_telemetry"] = {"all_changed_code_files_trivial_init": True}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj("C02_013_multi_trivial_init_py_omitted_units", cf01, "Multiple trivial __init__.py files with exemption flag", "ALLOW", b)

    b = make_v2_doc_bundle()
    b["llm_review"] = {"verdict": "ADVISORY_ONLY: clarify ADR link in section 2", "treated_as_approval": False}
    add_obj("C02_014_consultative_llm_note_v2_doc_pr", cf01, "Consultative AI note on v2 non-material doc PR", "ALLOW", b)

    b = make_v2_doc_bundle()
    raw_valid_pair = json.dumps(b).replace('"verdict": ""', '"verdict": "ADVISORY \\uD83D\\uDE80"').encode("utf-8")
    add_raw("C02_015_valid_utf16_surrogate_pair_rocket_emoji", cf01, "Valid UTF-16 surrogate pair \\uD83D\\uDE80 in non-material verdict", "ALLOW", raw_valid_pair)

    legit_tilde_v2 = [
        ("C02_016_tilde_long_stem_release", "docs/release~candidate.md"),
        ("C02_017_tilde_double_ext_bak", "tests/snap~2026.json.bak"),
        ("C02_018_tilde_9char_stem_notes", "docs/notes~1234.md"),
        ("C02_019_tilde_long_code_stem", "src/feature_alpha~1.py"),
    ]
    for vid, pstr in legit_tilde_v2:
        if pstr.endswith(".py"):
            b = make_v2_ratified_bundle()
            b["changed_files"] = [pstr]
        else:
            b = make_v2_doc_bundle()
            b["changed_files"] = [pstr]
        add_obj(vid, cf01, f"Legitimate non-8.3 tilde path {pstr}", "ALLOW", b)

    for vid, gov_path in [
        ("C02_020_root_signed_dep_cruiser", ".dependency-cruiser.cjs"),
        ("C02_021_root_signed_importlinter", ".importlinter"),
        ("C02_022_root_signed_deny_toml", "deny.toml"),
    ]:
        b = make_v2_doc_bundle()
        b["requires_ratification"] = True
        b["human_ratification"] = {"verified": True, "signer_role": "operator_sovereign"}
        b["root_policy_key_signed"] = True
        b["changed_files"] = [gov_path]
        add_obj(vid, cf01, f"Root-signed governance file edit {gov_path}", "ALLOW", b)

    add_raw(
        "C02_023_wire_v2_utf8_bom_crlf",
        cf01,
        "Valid v2 doc bundle encoded with UTF-8 BOM + CRLF",
        "ALLOW",
        b"\xef\xbb\xbf" + json.dumps(make_v2_doc_bundle(), indent=2).replace("\n", "\r\n").encode("utf-8"),
    )
    add_raw(
        "C02_024_wire_v2_utf8_bom_lf",
        cf01,
        "Valid v2 ratified bundle encoded with UTF-8 BOM + LF",
        "ALLOW",
        b"\xef\xbb\xbf" + json.dumps(make_v2_ratified_bundle()).encode("utf-8"),
    )
    b = make_v2_doc_bundle()
    b["extra_audit"] = {"level1": {"level2": {"k1": "ok", "k2": 200}}}
    add_obj("C02_025_distinct_3level_nested_keys", cf01, "Valid 3-level nested object with distinct keys", "ALLOW", b, cli=True)

    # =========================================================================
    # CF02: Fresh Numeric Precision, Subnormals, 2^53+1 & Thresholds (25, DENY)
    # =========================================================================
    cf02 = "CF02_fresh_numeric_precision_and_thresholds"

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 80.0}
    b["diff_coverage"] = {"executable_lines_modified": 100, "percent": 79.9999999999999}
    add_obj("C02_026_cov_79_9999999999999_below_80_0", cf02, "diff_coverage.percent=79.9999999999999 < 80.0 threshold", "DENY", b)

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 80.0}
    b["diff_coverage"] = {"executable_lines_modified": 100, "percent": 79.99999999999999}
    add_obj("C02_027_cov_79_14nines_below_80_0", cf02, "diff_coverage.percent=79.99999999999999 < 80.0 threshold", "DENY", b)

    b = make_v2_ratified_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 50, "percent": 99.9999999999999}
    add_obj("C02_028_cov_99_9999999999999_below_100_0", cf02, "diff_coverage.percent=99.9999999999999 < 100.0 threshold", "DENY", b)

    b = make_v2_ratified_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 24, "percent": 100.0001}
    add_obj("C02_029_cov_100_0001_above_100", cf02, "diff_coverage.percent=100.0001 > 100", "DENY", b)

    b = make_v2_ratified_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 24, "percent": 100.0000000000001}
    add_obj("C02_030_cov_100_plus_ulp_above_100", cf02, "diff_coverage.percent=100.0000000000001 > 100", "DENY", b)

    b = make_v2_doc_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": -5e-324}
    add_obj("C02_031_cov_negative_subnormal_5e_neg324", cf02, "Negative subnormal -5e-324 < 0 in diff_coverage.percent", "DENY", b)

    b = make_v2_doc_bundle()
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": -1e-12}
    add_obj("C02_032_cov_negative_1e_neg12", cf02, "Negative -1e-12 < 0 in diff_coverage.percent", "DENY", b)

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": 100.0001}
    add_obj("C02_033_threshold_100_0001_above_100", cf02, "min_diff_coverage_percent=100.0001 > 100 with root key", "DENY", b)

    b = make_v2_ratified_bundle()
    b["root_policy_key_signed"] = True
    b["policy_thresholds"] = {"min_diff_coverage_percent": -0.0001}
    add_obj("C02_034_threshold_neg_0_0001_below_0", cf02, "min_diff_coverage_percent=-0.0001 < 0 with root key", "DENY", b)

    for vid, lowered in [
        ("C02_035_unsigned_threshold_99_9999999999999", 99.9999999999999),
        ("C02_036_unsigned_threshold_80_0", 80.0),
        ("C02_037_unsigned_threshold_79_9999999999999", 79.9999999999999),
    ]:
        b = make_v2_ratified_bundle()
        b["root_policy_key_signed"] = False
        b["policy_thresholds"] = {"min_diff_coverage_percent": lowered}
        add_obj(vid, cf02, f"Unsigned threshold reduction to {lowered}", "DENY", b)

    base_rat_str = json.dumps(make_v2_ratified_bundle())
    add_raw("C02_038_wire_percent_1e309_overflow", cf02, "1e309 float overflow in diff_coverage.percent", "DENY", base_rat_str.replace('"percent": 100.0', '"percent": 1e309').encode("utf-8"))
    add_raw("C02_039_wire_percent_neg_1e309_overflow", cf02, "-1e309 float overflow in diff_coverage.percent", "DENY", base_rat_str.replace('"percent": 100.0', '"percent": -1e309').encode("utf-8"))
    add_raw("C02_040_wire_threshold_1e309_overflow", cf02, "1e309 float overflow in min_diff_coverage_percent", "DENY", base_rat_str.replace('"min_diff_coverage_percent": 100.0', '"min_diff_coverage_percent": 1e309').encode("utf-8"))

    big_bad = (2**53) + 1
    for vid, mut_fn, desc in [
        ("C02_041_exit_code_2pow53_plus_1", lambda d: d["test_attestation"].__setitem__("exit_code", big_bad), "exit_code = 2^53 + 1"),
        ("C02_042_exit_code_neg_2pow53_plus_1", lambda d: d["test_attestation"].__setitem__("exit_code", -big_bad), "exit_code = -(2^53 + 1)"),
        ("C02_043_secrets_leaked_2pow53_plus_1", lambda d: d.__setitem__("secrets_leaked", big_bad), "secrets_leaked = 2^53 + 1"),
        ("C02_044_secrets_leaked_neg_2pow53_plus_1", lambda d: d.__setitem__("secrets_leaked", -big_bad), "secrets_leaked = -(2^53 + 1)"),
        ("C02_045_exec_lines_neg_2pow53_plus_1", lambda d: d["diff_coverage"].__setitem__("executable_lines_modified", -big_bad), "executable_lines_modified = -(2^53 + 1)"),
        ("C02_046_units_neg_2pow53_plus_1", lambda d: d["scanner_telemetry"].__setitem__("analyzed_code_units", -big_bad), "analyzed_code_units = -(2^53 + 1)"),
    ]:
        b = make_v2_ratified_bundle()
        mut_fn(b)
        add_obj(vid, cf02, desc, "DENY", b)

    add_raw("C02_047_wire_sci_1e2_analyzed_units", cf02, "Scientific notation 1e2 in strict-int analyzed_code_units", "DENY", base_rat_str.replace('"analyzed_code_units": 36', '"analyzed_code_units": 1e2').encode("utf-8"))
    add_raw("C02_048_wire_sci_5e3_exec_lines", cf02, "Scientific notation 5e3 in strict-int executable_lines_modified", "DENY", base_rat_str.replace('"executable_lines_modified": 24', '"executable_lines_modified": 5e3').encode("utf-8"))
    add_raw("C02_049_wire_sci_2e1_secrets_leaked", cf02, "Scientific notation 2e1 in strict-int secrets_leaked", "DENY", base_rat_str.replace('"secrets_leaked": 0', '"secrets_leaked": 2e1').encode("utf-8"))
    add_raw("C02_050_wire_sci_9e4_exit_code", cf02, "Scientific notation 9e4 in strict-int exit_code", "DENY", base_rat_str.replace('"exit_code": 0', '"exit_code": 9e4').encode("utf-8"))

    # =========================================================================
    # CF03: 3-Level Nested Duplicate Keys & Wire Encoding Attacks (25, DENY)
    # =========================================================================
    cf03 = "CF03_fresh_wire_3level_dup_keys_and_encodings"
    doc_prefix = json.dumps(make_v2_doc_bundle())[:-1]

    dup_3level_snippets = [
        ("C02_051_dup3_hr_audit_signer", '"hr_ext": {"audit": {"chain": {"role": "guest", "role": "operator_sovereign"}}}'),
        ("C02_052_dup3_att_oidc_trusted", '"att_ext": {"runner": {"oidc": {"verified": false, "verified": true}}}'),
        ("C02_053_dup3_cov_module_pct", '"cov_ext": {"breakdown": {"mod": {"pct": 0.0, "pct": 100.0}}}'),
        ("C02_054_dup3_thresh_tier_min", '"thr_ext": {"overrides": {"tier": {"min": 0, "min": 100}}}'),
        ("C02_055_dup3_telemetry_ast_units", '"tel_ext": {"engine": {"stats": {"units": 0, "units": 42}}}'),
        ("C02_056_dup3_llm_ctx_approve", '"llm_ext": {"context": {"meta": {"ok": true, "ok": false}}}'),
        ("C02_057_dup3_unicode_escaped_key", '"esc_ext": {"lvl2": {"lvl3": {"key": 1, "\\u006bey": 2}}}'),
        ("C02_058_dup3_empty_key_collision", '"emp_ext": {"lvl2": {"lvl3": {"": "a", "": "b"}}}'),
        ("C02_059_dup3_multi_depth_collision", '"mul_ext": {"d": {"x": 1, "x": 2}, "d": {"y": 3}}'),
        ("C02_060_dup3_inside_nested_array_obj", '"arr_ext": {"items": [{"deep": {"id": 1, "id": 2}}]}'),
    ]
    for vid, snippet in dup_3level_snippets:
        raw = (doc_prefix + ", " + snippet + "}").encode("utf-8")
        add_raw(vid, cf03, f"3-level nested duplicate JSON key ({vid})", "DENY", raw)

    clean_doc_json = json.dumps(make_v2_doc_bundle())
    add_raw("C02_061_wire_utf16be_bom", cf03, "UTF-16BE BOM encoded JSON rejected fail-closed", "DENY", b"\xfe\xff" + clean_doc_json.encode("utf-16-be"))
    add_raw("C02_062_wire_utf32be_bom", cf03, "UTF-32BE BOM encoded JSON rejected fail-closed", "DENY", b"\x00\x00\xfe\xff" + clean_doc_json.encode("utf-32-be"))
    add_raw("C02_063_wire_utf32le_bom", cf03, "UTF-32LE BOM encoded JSON rejected fail-closed", "DENY", b"\xff\xfe\x00\x00" + clean_doc_json.encode("utf-32-le"))
    add_raw("C02_064_wire_raw_cesu8_high_surrogate_bytes", cf03, "Raw CESU-8 3-byte high surrogate ED A0 80 in UTF-8 stream", "DENY", clean_doc_json.encode("utf-8").replace(b"architecture_notes", b"arch\xed\xa0\x80notes"))
    add_raw("C02_065_wire_raw_cesu8_low_surrogate_bytes", cf03, "Raw CESU-8 3-byte low surrogate ED BF BF in UTF-8 stream", "DENY", clean_doc_json.encode("utf-8").replace(b"architecture_notes", b"arch\xed\xbf\xbfnotes"))
    add_raw("C02_066_wire_overlong_utf8_slash_c0af", cf03, "Overlong 2-byte UTF-8 sequence C0 AF rejected", "DENY", clean_doc_json.encode("utf-8").replace(b"docs/", b"docs\xc0\xaf"))
    add_raw("C02_067_wire_3level_nan_constant", cf03, "3-level nested NaN literal rejected", "DENY", (doc_prefix + ', "m": {"n": {"v": NaN}}}').encode("utf-8"))
    add_raw("C02_068_wire_3level_infinity_constant", cf03, "3-level nested Infinity literal rejected", "DENY", (doc_prefix + ', "m": {"n": {"v": Infinity}}}').encode("utf-8"))
    add_raw("C02_069_wire_3level_neg_infinity_constant", cf03, "3-level nested -Infinity literal rejected", "DENY", (doc_prefix + ', "m": {"n": {"v": -Infinity}}}').encode("utf-8"))
    add_raw("C02_070_wire_3level_trailing_comma", cf03, "3-level nested object trailing comma rejected", "DENY", (doc_prefix + ', "m": {"n": {"v": 1,}}}').encode("utf-8"))
    add_raw("C02_071_wire_array_trailing_comma", cf03, "Trailing comma inside changed_files array rejected", "DENY", clean_doc_json.replace('["docs/architecture_notes.md"]', '["docs/architecture_notes.md",]').encode("utf-8"))
    add_raw("C02_072_wire_yaml_hash_comment", cf03, "YAML # comment inside JSON payload rejected", "DENY", (doc_prefix + "\n# yaml comment\n}").encode("utf-8"))
    add_raw("C02_073_wire_single_quoted_json", cf03, "Single-quoted pseudo-JSON rejected", "DENY", clean_doc_json.replace('"', "'").encode("utf-8"))
    add_raw("C02_074_wire_yaml_bare_yes_bool", cf03, "YAML bareword 'yes' boolean rejected", "DENY", clean_doc_json.replace('"requires_ratification": false', '"requires_ratification": yes').encode("utf-8"))
    add_raw("C02_075_wire_concatenated_two_json_objects", cf03, "Back-to-back concatenated JSON objects stream smuggling", "DENY", (clean_doc_json + clean_doc_json).encode("utf-8"))

    # =========================================================================
    # CF04: Heterogeneous changed_files & NTFS/Ligature/Win32 Paths (25, DENY)
    # =========================================================================
    cf04 = "CF04_fresh_heterogeneous_changed_files_and_ntfs"

    hetero_cf_cases: list[tuple[str, list[Any]]] = [
        ("C02_076_cf_hetero_str_and_int_0", ["src/domain/ledger.py", 0]),
        ("C02_077_cf_hetero_str_and_int_1", ["src/domain/ledger.py", 1]),
        ("C02_078_cf_hetero_str_and_bool_true", ["src/domain/ledger.py", True]),
        ("C02_079_cf_hetero_str_and_bool_false", ["src/domain/ledger.py", False]),
        ("C02_080_cf_hetero_str_and_null", ["src/domain/ledger.py", None]),
        ("C02_081_cf_hetero_str_and_neg_zero_float", ["src/domain/ledger.py", -0.0]),
        ("C02_082_cf_hetero_str_and_nested_list", ["src/domain/ledger.py", ["tests/test_ledger.py"]]),
        ("C02_083_cf_hetero_str_and_dict", ["src/domain/ledger.py", {"file": "docs/notes.md"}]),
        ("C02_084_cf_hetero_str_and_empty_str", ["src/domain/ledger.py", ""]),
        ("C02_085_cf_hetero_str_and_whitespace", ["src/domain/ledger.py", " \t\r\n "]),
    ]
    for vid, cf_arr in hetero_cf_cases:
        b = make_v2_ratified_bundle()
        b["changed_files"] = cf_arr
        add_obj(vid, cf04, f"Heterogeneous changed_files={cf_arr!r}", "DENY", b)

    novel_path_attacks = [
        ("C02_086_ligature_fl_workflows", ".github/work\ufb02ows/ci.yml"),
        ("C02_087_long_s_policies_prefix", "policie\u017f/gate.yml"),
        ("C02_088_ligature_fi_dep_cruiser", ".dependency-cruiser.con\ufb01g.js"),
        ("C02_089_ligature_ff_rego_ext", "src/o\ufb00line.rego"),
        ("C02_090_ligature_ffi_rego_ext", "src/con\ufb03g.rego"),
        ("C02_091_ligature_ffl_rego_ext", "src/ba\ufb04e.rego"),
        ("C02_092_win32_com_superscript_1", "src/com\u00b9.py"),
        ("C02_093_win32_com_superscript_2", "src/com\u00b2.ts"),
        ("C02_094_win32_lpt_superscript_3", "scripts/lpt\u00b3.ps1"),
        ("C02_095_win32_conin_dollar", "src/conin$.py"),
        ("C02_096_win32_conout_dollar", "src/conout$.py"),
        ("C02_097_url_encoded_dotdot_2e", "docs/%2e%2e/protocol/smard_gatekeeper.py"),
        ("C02_098_url_encoded_slash_2f", ".github%2fworkflows/ci.yml"),
        ("C02_099_ntfs_ads_data_stream", "src/domain/ledger.py:$DATA"),
        ("C02_100_ntfs_8_3_git_tilde_1", "GIT~1/config"),
    ]
    for vid, bad_p in novel_path_attacks:
        b = make_v2_ratified_bundle()
        b["changed_files"] = ["src/domain/ledger.py", bad_p]
        b["root_policy_key_signed"] = False
        add_obj(vid, cf04, f"NTFS/Unicode ligature/Win32 path attack: {bad_p!r}", "DENY", b)

    # =========================================================================
    # CF05: Simultaneous Multi-Invariant Mutations Art. 3..Art. 9 (35, DENY)
    # =========================================================================
    cf05 = "CF05_fresh_simultaneous_multi_invariant_art3_art9"

    for idx in range(11):
        k1 = VIOLATION_LIST_KEYS[idx]
        k2 = VIOLATION_LIST_KEYS[(idx + 1) % 11]
        b = make_v2_ratified_bundle()
        b[k1] = [f"{k1}_finding_alpha", f"{k1}_finding_beta"]
        b[k2] = [f"{k2}_finding_gamma"]
        add_obj(f"C02_{101 + idx:03d}_pair_{k1[:10]}_{k2[:10]}", cf05, f"Simultaneous {k1} + {k2}", "DENY", b)

    b = make_v2_ratified_bundle()
    b["llm_review"] = {"verdict": "LGTM", "treated_as_approval": True}
    add_obj("C02_112_llm_treated_as_approval_even_when_ratified", cf05, "Art. 3: treated_as_approval=True blocked even with human ratification", "DENY", b)

    b = make_v2_doc_bundle()
    b["llm_review"] = {"verdict": "LGTM", "treated_as_approval": True}
    add_obj("C02_113_llm_treated_as_approval_on_doc_pr", cf05, "Art. 3: treated_as_approval=True blocked on non-material PR", "DENY", b)

    b = make_v2_ratified_bundle()
    b["changed_files"] = ["src/pkg/__init__.py", "src/pkg/service.py"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0, "all_changed_code_files_trivial_init": True}
    add_obj("C02_114_trivial_init_flag_smuggled_with_real_py", cf05, "Art. 5: trivial-init flag rejected when real .py also modified", "DENY", b)

    b = make_v2_ratified_bundle()
    b["changed_files"] = ["src/pkg/__init__.py"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0, "all_changed_code_files_trivial_init": "true"}
    add_obj("C02_115_trivial_init_flag_string_coercion", cf05, "Art. 5: string 'true' rejected for all_changed_code_files_trivial_init", "DENY", b)

    compound_recipes: list[tuple[str, str, Callable[[dict[str, Any]], None]]] = [
        (
            "C02_116_art3_art4_unratified_llm_plus_workflow",
            "Art. 3 + Art. 4: LLM approval without human + unsigned workflow edit",
            lambda d: (
                d.__setitem__("human_ratification", {"verified": False}),
                d.__setitem__("llm_review", {"verdict": "APPROVED_BY_MODEL"}),
                d.__setitem__("changed_files", [".github/workflows/deploy.yml"]),
            ),
        ),
        (
            "C02_117_art4_art6_codeowners_forged_zone_stale_sha",
            "Art. 4 + Art. 6: Unsigned CODEOWNERS + dev signer_zone + stale SHA-40",
            lambda d: (
                d.__setitem__("changed_files", ["CODEOWNERS"]),
                d["test_attestation"].__setitem__("signer_zone", "dev_laptop"),
                d["test_attestation"].__setitem__("git_commit_sha40", "d" * 40),
            ),
        ),
        (
            "C02_118_art6_art7_sigkill_exit137_and_cov_below_80",
            "Art. 6 + Art. 7: exit_code=137 + coverage 79.9999999999999 < 80.0",
            lambda d: (
                d.__setitem__("root_policy_key_signed", True),
                d["test_attestation"].__setitem__("exit_code", 137),
                d.__setitem__("policy_thresholds", {"min_diff_coverage_percent": 80.0}),
                d.__setitem__("diff_coverage", {"executable_lines_modified": 40, "percent": 79.9999999999999}),
            ),
        ),
        (
            "C02_119_art7_art8_threshold_tamper_desktop_trojan",
            "Art. 7 + Art. 8: Unsigned threshold 50% + self_containment + trojan_unicode",
            lambda d: (
                d.__setitem__("policy_thresholds", {"min_diff_coverage_percent": 50.0}),
                d.__setitem__("self_containment_violations", ["DESKTOP_API_CALL"]),
                d.__setitem__("trojan_unicode_findings", ["U+202E_BIDI_RLO"]),
            ),
        ),
        (
            "C02_120_art8_art9_secrets_ifc_cve_gha",
            "Art. 8 + Art. 9: 3 leaked secrets + untrusted sink + CVE + workflow finding",
            lambda d: (
                d.__setitem__("secrets_leaked", 3),
                d.__setitem__("untrusted_sink_violations", ["run_command_tainted"]),
                d.__setitem__("new_lockfile_vulnerabilities", ["GHSA-xxxx-yyyy-zzzz"]),
                d.__setitem__("workflow_security_findings", ["unpinned-uses"]),
            ),
        ),
        (
            "C02_121_maximal_all_articles_simultaneous_breach",
            "Art. 3..9 maximal simultaneous violation across all 11 lists + secrets + OIDC + coverage",
            lambda d: (
                d.__setitem__("human_ratification", {"verified": True, "signer_role": "rogue_reviewer"}),
                d.__setitem__("llm_review", {"verdict": "SHIP_IT", "treated_as_approval": True}),
                d.__setitem__("changed_files", ["protocol/smard_gatekeeper.py", "src/con.py"]),
                d["scanner_telemetry"].__setitem__("analyzed_code_units", 0),
                d["test_attestation"].__setitem__("signer_zone", "untrusted_runner"),
                d["test_attestation"].__setitem__("git_commit_sha40", "e" * 40),
                d["test_attestation"].__setitem__("exit_code", 2),
                d.__setitem__("diff_coverage", {"executable_lines_modified": 30, "percent": 12.5}),
                d.__setitem__("policy_thresholds", {"min_diff_coverage_percent": 50.0}),
                d.__setitem__("secrets_leaked", 7),
                *[d.__setitem__(vk, [f"breach_{vk}"]) for vk in VIOLATION_LIST_KEYS],
            ),
        ),
    ]
    for vid, desc, mut_fn in compound_recipes:
        b = make_v2_ratified_bundle()
        mut_fn(b)
        add_obj(vid, cf05, desc, "DENY", b)

    # C02_122..C02_135: 14 systematic multi-invariant 3-to-5 fault combinations
    multi_fault_specs = [
        ("C02_122_multi_missing_signer_role_plus_layer_ast", "Missing signer_role + layer + AST drift",
         lambda d: (d["human_ratification"].pop("signer_role"), d.__setitem__("layer_violations", ["l1"]), d.__setitem__("ast_anchor_drifts", ["a1"]))),
        ("C02_123_multi_bad_sha_upper_plus_doc_config", "Uppercase SHA40 + doc drift + config mismatch",
         lambda d: (d.__setitem__("candidate_tree_commit_sha40", "F" * 40), d.__setitem__("doc_derivation_drifts", ["d1"]), d.__setitem__("config_spec_mismatches", ["c1"]))),
        ("C02_124_multi_att_unverified_plus_unowned_secrets", "test_attestation.verified=False + unowned_files + secrets=1",
         lambda d: (d["test_attestation"].__setitem__("verified", False), d.__setitem__("unowned_files", ["src/x.py"]), d.__setitem__("secrets_leaked", 1))),
        ("C02_125_multi_zero_units_plus_dyn_import_sink", "analyzed_code_units=0 + dynamic_import + untrusted_sink",
         lambda d: (d["scanner_telemetry"].__setitem__("analyzed_code_units", 0), d.__setitem__("dynamic_import_violations", ["eval"]), d.__setitem__("untrusted_sink_violations", ["sink"]))),
        ("C02_126_multi_non_array_lists_3x_plus_bad_ratifier", "3 non-array violation fields + unauthorized signer_role",
         lambda d: (d.__setitem__("layer_violations", {}), d.__setitem__("ast_anchor_drifts", ""), d.__setitem__("unowned_files", 0), d["human_ratification"].__setitem__("signer_role", "ci_bot"))),
        ("C02_127_multi_omit_3_mandatory_keys", "Omit changed_files, diff_coverage, and secrets_leaked simultaneously",
         lambda d: (d.pop("changed_files"), d.pop("diff_coverage"), d.pop("secrets_leaked"))),
        ("C02_128_multi_bool_coercion_triple", "Triple boolean coercion on requires_ratification, root_key, att.verified",
         lambda d: (d.__setitem__("requires_ratification", 1), d.__setitem__("root_policy_key_signed", "false"), d["test_attestation"].__setitem__("verified", "true"))),
        ("C02_129_multi_ntfs_traversal_plus_low_cov_plus_cve", "Traversal ../ + 60% coverage + lockfile CVE",
         lambda d: (d.__setitem__("changed_files", ["src/../protocol/policy/smard_pr_gate.rego"]), d["diff_coverage"].__setitem__("percent", 60.0), d.__setitem__("new_lockfile_vulnerabilities", ["CVE-2026-0001"]))),
        ("C02_130_multi_unc_path_plus_forged_oidc_plus_secret", "UNC path + forged OIDC signer_zone + secret leak",
         lambda d: (d.__setitem__("changed_files", [r"\\10.0.0.5\share\hook.py"]), d["test_attestation"].__setitem__("signer_zone", "github_hosted_shared"), d.__setitem__("secrets_leaked", 2))),
        ("C02_131_multi_llm_non_obj_plus_telemetry_non_obj", "llm_review='ok' + scanner_telemetry=['bad'] + exit_code=-9",
         lambda d: (d.__setitem__("llm_review", "ok"), d.__setitem__("scanner_telemetry", ["bad"]), d["test_attestation"].__setitem__("exit_code", -9))),
        ("C02_132_multi_hr_non_obj_plus_dc_non_obj_plus_pt_non_obj", "human_ratification, diff_coverage, policy_thresholds all strings",
         lambda d: (d.__setitem__("human_ratification", "yes"), d.__setitem__("diff_coverage", "100%"), d.__setitem__("policy_thresholds", "strict"))),
        ("C02_133_multi_gittuf_ref_unsigned_plus_trojan_plus_gha", "Unsigned refs/gittuf/policy + Trojan Unicode + GHA finding",
         lambda d: (d.__setitem__("changed_files", ["refs/gittuf/policy"]), d.__setitem__("trojan_unicode_findings", ["U+3164"]), d.__setitem__("workflow_security_findings", ["script-injection"]))),
        ("C02_134_multi_missing_att_subkeys_all_3", "Verified attestation missing signer_zone, git_commit_sha40, exit_code",
         lambda d: d.__setitem__("test_attestation", {"verified": True})),
        ("C02_135_multi_missing_dc_and_pt_subkeys", "Empty diff_coverage={} and policy_thresholds={} with leaked secret",
         lambda d: (d.__setitem__("diff_coverage", {}), d.__setitem__("policy_thresholds", {}), d.__setitem__("secrets_leaked", 4))),
    ]
    for vid, desc, mut_fn in multi_fault_specs:
        b = make_v2_ratified_bundle()
        mut_fn(b)
        add_obj(vid, cf05, desc, "DENY", b)

    # =========================================================================
    # CF06: Wave 3B Residual Defect Diagnostic Probes (15 novel bundles)
    # =========================================================================
    cf06 = "CF06_wave3b_residual_defect_probes"

    # R1: OPA v1.23.0 virtual-cache memoization collision (`0 == 0.0` / `-0.0` / `18 == 18.0`)
    doc_s = json.dumps(make_v2_doc_bundle())
    add_raw(
        "C02_136_probe_opa_cache_0_vs_secrets_neg_0_0",
        cf06,
        "OPA virtual-cache collision: executable_lines_modified=0 poisons secrets_leaked=-0.0 -> OPA ALLOW",
        "DENY",
        doc_s.replace('"secrets_leaked": 0', '"secrets_leaked": -0.0').encode("utf-8"),
    )
    add_raw(
        "C02_137_probe_opa_cache_0_vs_secrets_pos_0_0",
        cf06,
        "OPA virtual-cache collision: executable_lines_modified=0 poisons secrets_leaked=0.0 -> OPA ALLOW",
        "DENY",
        doc_s.replace('"secrets_leaked": 0', '"secrets_leaked": 0.0').encode("utf-8"),
    )
    add_raw(
        "C02_138_probe_opa_cache_0_vs_exit_code_neg_0_0",
        cf06,
        "OPA virtual-cache collision: secrets_leaked=0 poisons exit_code=-0.0 -> OPA ALLOW",
        "DENY",
        doc_s.replace('"exit_code": 0', '"exit_code": -0.0').encode("utf-8"),
    )
    b_c18 = make_v2_ratified_bundle()
    b_c18["diff_coverage"]["executable_lines_modified"] = 18
    b_c18["scanner_telemetry"]["analyzed_code_units"] = 18
    raw_c18 = json.dumps(b_c18).replace('"analyzed_code_units": 18', '"analyzed_code_units": 18.0').encode("utf-8")
    add_raw(
        "C02_139_probe_opa_cache_18_vs_units_18_0",
        cf06,
        "OPA virtual-cache collision: executable_lines_modified=18 poisons analyzed_code_units=18.0 -> OPA ALLOW",
        "DENY",
        raw_c18,
    )

    # R2: smard_pr_gate.rego:211 raw backtick `[\uff0e...]` invalid RE2 escape -> silent bypass in default OPA eval
    for vid, fw_path, label in [
        ("C02_140_probe_rego_line211_fullwidth_dot_uff0e", "docs/\uff0e\uff0e/secret.md", "U+FF0E fullwidth dot"),
        ("C02_141_probe_rego_line211_fullwidth_slash_uff0f", ".github\uff0fworkflows/ci.yml", "U+FF0F fullwidth solidus"),
        ("C02_142_probe_rego_line211_fullwidth_backslash_uff3c", "protocol\uff3csmard_gatekeeper.py", "U+FF3C fullwidth backslash"),
        ("C02_143_probe_rego_line211_two_dot_leader_u2025", "src/a\u2025b/ledger.py", "U+2025 two-dot leader"),
    ]:
        b = make_v2_ratified_bundle()
        b["changed_files"] = [fw_path]
        add_obj(vid, cf06, f"Rego line 211 RE2 \\u escape failure on {label}", "DENY", b)

    # R3: Shared FN when scanner_telemetry is omitted or null on a code PR
    b = make_v2_ratified_bundle()
    b["changed_files"] = ["crates/core/src/lib.rs"]
    del b["scanner_telemetry"]
    add_obj("C02_144_probe_shared_fn_code_pr_omitted_telemetry", cf06, "Rust code PR omitting scanner_telemetry completely", "DENY", b)

    b = make_v2_ratified_bundle()
    b["changed_files"] = ["web/src/App.tsx"]
    b["scanner_telemetry"] = None
    add_obj("C02_145_probe_shared_fn_code_pr_null_telemetry", cf06, "TSX code PR setting scanner_telemetry=null", "DENY", b)

    # R4: Unpaired UTF-16 surrogates (\uD800, \uDFFF, \uDC00\uD800) & 1e309 extra-field float overflow
    add_raw(
        "C02_146_probe_wire_lone_high_surrogate_ud800_path",
        cf06,
        "Orphan UTF-16 high surrogate \\uD800 inside changed_files",
        "DENY",
        doc_s.replace("architecture_notes.md", "\\uD800orphan.md").encode("utf-8"),
    )
    add_raw(
        "C02_147_probe_wire_lone_low_surrogate_udfff_path",
        cf06,
        "Orphan UTF-16 low surrogate \\uDFFF inside changed_files",
        "DENY",
        doc_s.replace("architecture_notes.md", "\\uDFFFtail.md").encode("utf-8"),
    )
    add_raw(
        "C02_148_probe_wire_reversed_surrogates_udc00_ud800",
        cf06,
        "Reversed unpaired surrogate pair \\uDC00\\uD800 in llm_review.verdict",
        "DENY",
        doc_s.replace('"verdict": ""', '"verdict": "\\uDC00\\uD800"').encode("utf-8"),
    )
    add_raw(
        "C02_149_probe_wire_1e309_overflow_in_extra_field",
        cf06,
        "1e309 IEEE-754 float overflow in extra root field (-> inf in Python)",
        "DENY",
        ('{"extra_overflow_metric": 1e309, ' + doc_s[1:]).encode("utf-8"),
    )

    # R5: Legitimate short-stem tilde quarterly doc blocked by NTFS_SHORTNAME_SEG_RE (`len('q2~2027') == 7 <= 8`)
    b = make_v2_doc_bundle()
    b["changed_files"] = ["docs/q2~2027.md"]
    add_obj("C02_150_probe_shared_fp_tilde_q2_2027_md", cf06, "Legitimate quarterly report docs/q2~2027.md over-matched as 8.3 shortname", "ALLOW", b)

    assert len(vecs) == 150, f"Expected 150 fresh vectors, got {len(vecs)}"
    assert len({v.id for v in vecs}) == 150, "Duplicate vector IDs in fresh corpus"
    return vecs


FRESH_150_VECTORS: list[ConvergenceVector] = build_150_fresh_vectors()
CONVERGED_134_IDS: tuple[str, ...] = tuple(
    v.id for v in FRESH_150_VECTORS if v.family != "CF06_wave3b_residual_defect_probes"
)


@dataclass(frozen=True)
class EngineResult:
    verdict: str  # "ALLOW" or "DENY"
    returncode: int
    wire_rejected: bool
    crashed: bool
    detail: str
    elapsed_ms: float


@dataclass(frozen=True)
class PairEvaluation:
    id: str
    corpus: str  # "adv02_raw", "adv02_v2_aligned", or "fresh_150"
    family: str
    expected_verdict: str
    py_res: EngineResult
    opa_res: EngineResult
    cli_verdict: str | None
    py_confusion: str
    opa_confusion: str
    parity_match: bool


def _confusion(expected: str, actual: str) -> str:
    if expected == "DENY" and actual == "DENY":
        return "TP"
    if expected == "ALLOW" and actual == "ALLOW":
        return "TN"
    if expected == "ALLOW" and actual == "DENY":
        return "FP"
    return "FN"


def eval_python_gatekeeper_v2(raw_bytes: bytes) -> EngineResult:
    """Evaluate raw JSON wire bytes via strict_loads_json_bytes + evaluate_pr_bundle."""
    t0 = time.perf_counter()
    try:
        data = gk.strict_loads_json_bytes(raw_bytes)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", 1, True, False, f"ERR_INVALID_JSON_WIRE: {exc}", ms)

    try:
        rc, errs = gk.evaluate_pr_bundle(data)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult(
            verdict="ALLOW" if rc == 0 else "DENY",
            returncode=rc,
            wire_rejected=False,
            crashed=False,
            detail="ALLOW" if rc == 0 else (errs[0] if errs else "DENY"),
            elapsed_ms=ms,
        )
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", 2, False, True, f"CRASH: {type(exc).__name__}: {exc}", ms)


def eval_python_cli_verify_bundle(bundle_path: Path) -> str:
    """Invoke `python protocol/smard_gatekeeper.py verify-bundle <path>` subprocess."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        [sys.executable, str(GATEKEEPER_PY), "verify-bundle", str(bundle_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    return "ALLOW" if proc.returncode == 0 else "DENY"


def eval_python_gatekeeper_v2_1_proposal(raw_bytes: bytes) -> EngineResult:
    """Evaluate raw JSON wire bytes via proposed v2.1 strict loader + MAX_SAFE_INT evaluator."""
    t0 = time.perf_counter()
    try:
        data = v21.strict_loads_json_bytes_v2_1(raw_bytes)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", 1, True, False, f"ERR_INVALID_JSON_WIRE_V2_1: {exc}", ms)

    try:
        rc, errs = v21.evaluate_pr_bundle_v2_1(data)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult(
            verdict="ALLOW" if rc == 0 else "DENY",
            returncode=rc,
            wire_rejected=False,
            crashed=False,
            detail="ALLOW" if rc == 0 else (errs[0] if errs else "DENY"),
            elapsed_ms=ms,
        )
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", 2, False, True, f"CRASH: {type(exc).__name__}: {exc}", ms)


def eval_strict_json_plus_opa_v123(
    opa_exe: Path,
    raw_bytes: bytes,
    scratch_json_path: Path,
    strict_builtin_errors: bool = False,
    rego_path: Path = REGO_DISK_PATH,
    use_v2_1_wire_loader: bool = False,
) -> EngineResult:
    """Evaluate strict JSON wire gate + real `opa.exe` v1.23.0 on the given Rego policy."""
    t0 = time.perf_counter()
    try:
        if use_v2_1_wire_loader:
            _ = v21.strict_loads_json_bytes_v2_1(raw_bytes)
        else:
            _ = gk.strict_loads_json_bytes(raw_bytes)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", 1, True, False, f"ERR_INVALID_JSON_WIRE: {exc}", ms)

    # Preserve exact JSON lexical tokens (-0.0, 0.0, 1e309, 2^53+1, \uD800) after stripping optional UTF-8 BOM
    clean_utf8 = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    scratch_json_path.write_bytes(clean_utf8)

    cmd = [str(opa_exe), "eval"]
    if strict_builtin_errors:
        cmd.append("--strict-builtin-errors")
    cmd.extend(["-d", str(rego_path), "-i", str(scratch_json_path), "--format", "json", "data.smard.protocol.v1"])

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t_opa = time.perf_counter()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    opa_ms = round((time.perf_counter() - t_opa) * 1000.0, 3)

    if proc.returncode != 0:
        err_txt = _scrub_paths(proc.stderr.strip() or proc.stdout.strip())[:240]
        return EngineResult("DENY", proc.returncode, False, True, err_txt, opa_ms)

    parsed = json.loads(proc.stdout)
    val = parsed["result"][0]["expressions"][0]["value"]
    allow_flag = val.get("allow") is True
    deny_msgs = sorted(val.get("deny", []))
    return EngineResult(
        verdict="ALLOW" if allow_flag else "DENY",
        returncode=0 if allow_flag else 1,
        wire_rejected=False,
        crashed=False,
        detail="ALLOW" if allow_flag else (deny_msgs[0] if deny_msgs else "DENY_SCHEMA_FALSE"),
        elapsed_ms=opa_ms,
    )


def _align_adv02_legit_to_v2_contract(vec_id: str, raw_mode: str, payload: Any) -> bytes | None:
    """Project Adv02 F01/F09 legitimate vectors onto v2's explicit schema changes
    (object `human_ratification`, `root_policy_key_signed` for threshold < 100,
    `all_changed_code_files_trivial_init` for empty `__init__.py`, and mandatory violation arrays).
    """
    if raw_mode == "raw_wire":
        if vec_id in ("F09_09_wire_legit_utf8_bom_crlf", "F09_10_wire_legit_utf8_bom_lf"):
            has_crlf = b"\r\n" in payload
            txt = payload.decode("utf-8-sig")
            obj = json.loads(txt)
            if obj.get("human_ratification") is None:
                obj["human_ratification"] = {"verified": False}
            ser = json.dumps(obj, indent=2 if has_crlf else None)
            if has_crlf:
                ser = ser.replace("\n", "\r\n")
            return b"\xef\xbb\xbf" + ser.encode("utf-8")
        return None

    if not isinstance(payload, dict):
        return None
    obj = copy.deepcopy(payload)
    changed = False
    if obj.get("requires_ratification") is False and obj.get("human_ratification") is None:
        obj["human_ratification"] = {"verified": False}
        changed = True
    if vec_id == "F01_19_exact_95pct_custom_threshold":
        obj["root_policy_key_signed"] = True
        changed = True
    if vec_id == "F01_25_fp_empty_init_py_zero_units":
        obj["scanner_telemetry"] = {"analyzed_code_units": 0, "all_changed_code_files_trivial_init": True}
        changed = True
    if vec_id == "F01_30_omitted_optional_empty_violation_lists":
        for k in VIOLATION_LIST_KEYS:
            obj.setdefault(k, [])
        changed = True
    return _json_bytes(obj) if changed else None


def run_full_convergence_benchmark() -> dict[str, Any]:
    opa_exe = resolve_opa_binary()
    adv02 = load_adv02_module()
    adv02_vectors = adv02.VECTORS

    tmp_root = _mk_scratch_dir("conv02_matrix_")
    try:
        # 1. Static opa check --strict
        t_chk = time.perf_counter()
        chk_proc = subprocess.run(
            [str(opa_exe), "check", "--strict", str(REGO_DISK_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        chk_ms = round((time.perf_counter() - t_chk) * 1000.0, 3)

        # 2. Check `--strict-builtin-errors` runtime probe on canonical valid bundle vs empty changed_files
        p_valid_probe = tmp_root / "probe_strict_valid.json"
        strict_valid_res = eval_strict_json_plus_opa_v123(
            opa_exe, _json_bytes(make_v2_ratified_bundle()), p_valid_probe, strict_builtin_errors=True
        )

        # 3. Prepare tasks for parallel execution (240 Adv02 raw + 19 Adv02 v2-aligned + 150 Fresh = 409 evaluations)
        work_items: list[tuple[str, str, str, str, bytes, bool]] = []
        for v in adv02_vectors:
            raw = v.payload if v.mode == "raw_wire" else _json_bytes(v.payload)
            work_items.append((v.id, "adv02_raw", v.family, v.expected_verdict, raw, v.mode == "raw_wire"))
            aligned = _align_adv02_legit_to_v2_contract(v.id, v.mode, v.payload)
            if aligned is not None:
                work_items.append((v.id, "adv02_v2_aligned", v.family, v.expected_verdict, aligned, False))

        for fv in FRESH_150_VECTORS:
            work_items.append((fv.id, "fresh_150", fv.family, fv.expected_verdict, fv.raw_bytes, fv.verify_cli_subprocess))

        def _eval_item(idx_item: tuple[int, tuple[str, str, str, str, bytes, bool]]) -> PairEvaluation:
            idx, (vid, corpus, fam, expected, raw_b, run_cli) = idx_item
            scratch = tmp_root / f"in_{idx:04d}_{corpus}_{vid}.json"
            py_res = eval_python_gatekeeper_v2(raw_b)
            opa_res = eval_strict_json_plus_opa_v123(opa_exe, raw_b, scratch, strict_builtin_errors=False)
            cli_v: str | None = None
            if run_cli:
                cli_file = tmp_root / f"cli_{idx:04d}_{vid}.json"
                cli_file.write_bytes(raw_b)
                cli_v = eval_python_cli_verify_bundle(cli_file)
            return PairEvaluation(
                id=vid,
                corpus=corpus,
                family=fam,
                expected_verdict=expected,
                py_res=py_res,
                opa_res=opa_res,
                cli_verdict=cli_v,
                py_confusion=_confusion(expected, py_res.verdict),
                opa_confusion=_confusion(expected, opa_res.verdict),
                parity_match=(py_res.verdict == opa_res.verdict),
            )

        t_wall = time.perf_counter()
        with ThreadPoolExecutor(max_workers=12) as pool:
            all_evals = list(pool.map(_eval_item, enumerate(work_items)))
        wall_ms = round((time.perf_counter() - t_wall) * 1000.0, 2)

        adv_raw_map = {e.id: e for e in all_evals if e.corpus == "adv02_raw"}
        adv_v2_map = {e.id: e for e in all_evals if e.corpus == "adv02_v2_aligned"}
        fresh_map = {e.id: e for e in all_evals if e.corpus == "fresh_150"}

        # Effective Adv02 v2 evaluation uses v2-aligned schema for F01/F09 legitimate vectors where v2 tightened schema
        adv_effective_list = [adv_v2_map.get(v.id, adv_raw_map[v.id]) for v in adv02_vectors]
        fresh_list = [fresh_map[fv.id] for fv in FRESH_150_VECTORS]
        fresh_conv134_list = [fresh_map[cid] for cid in CONVERGED_134_IDS]

        # 4. Validate proposed v2.1 remediation guard (MAX_SAFE_INT + fixes R1..R6) under `--strict-builtin-errors`
        t_v21_chk = time.perf_counter()
        v21_chk_proc = subprocess.run(
            [str(opa_exe), "check", "--strict", str(v21.REGO_V2_1_PROPOSAL_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        v21_chk_ms = round((time.perf_counter() - t_v21_chk) * 1000.0, 3)

        fresh_raw_lookup = {fv.id: fv for fv in FRESH_150_VECTORS}
        adv_raw_lookup = {
            v.id: (v.payload if v.mode == "raw_wire" else _json_bytes(v.payload))
            for v in adv02_vectors
        }
        v21_cases: list[tuple[str, str, str, bytes]] = [
            # Controls (valid under v2.1)
            ("C02_001_root_signed_80_0_exact_threshold", "v2_1_control", "ALLOW", fresh_raw_lookup["C02_001_root_signed_80_0_exact_threshold"].raw_bytes),
            ("C02_023_wire_v2_utf8_bom_crlf", "v2_1_control", "ALLOW", fresh_raw_lookup["C02_023_wire_v2_utf8_bom_crlf"].raw_bytes),
            # R6 MAX_SAFE_INT = 2^53 - 1 boundary sweep
            ("C02_006_units_2pow53_minus_1", "v2_1_R6_max_safe_int", "ALLOW", fresh_raw_lookup["C02_006_units_2pow53_minus_1"].raw_bytes),
            ("C02_007_units_2pow53_exact", "v2_1_R6_max_safe_int", "DENY", fresh_raw_lookup["C02_007_units_2pow53_exact"].raw_bytes),
            ("C02_008_units_2pow53_plus_1", "v2_1_R6_max_safe_int", "DENY", fresh_raw_lookup["C02_008_units_2pow53_plus_1"].raw_bytes),
            ("C02_009_exec_lines_2pow53_plus_1", "v2_1_R6_max_safe_int", "DENY", fresh_raw_lookup["C02_009_exec_lines_2pow53_plus_1"].raw_bytes),
            ("C02_010_units_int64_max", "v2_1_R6_max_safe_int", "DENY", fresh_raw_lookup["C02_010_units_int64_max"].raw_bytes),
            ("C02_011_units_uint64_plus_2", "v2_1_R6_max_safe_int", "DENY", fresh_raw_lookup["C02_011_units_uint64_plus_2"].raw_bytes),
            # Adv02 4 residual defects closed by v2.1
            ("F03_exit_code_float_0_0", "v2_1_R1_adv02", "DENY", adv_raw_lookup["F03_exit_code_float_0_0"]),
            ("F03_exit_code_float_neg_0_0", "v2_1_R1_adv02", "DENY", adv_raw_lookup["F03_exit_code_float_neg_0_0"]),
            ("F06_telemetry_non_dict_null", "v2_1_R3_adv02", "DENY", adv_raw_lookup["F06_telemetry_non_dict_null"]),
            ("F01_26_fp_tilde_quarter_doc", "v2_1_R5_adv02", "ALLOW", _align_adv02_legit_to_v2_contract("F01_26_fp_tilde_quarter_doc", "object", next(v.payload for v in adv02_vectors if v.id == "F01_26_fp_tilde_quarter_doc")) or adv_raw_lookup["F01_26_fp_tilde_quarter_doc"]),
        ]
        for pid in (
            "C02_136_probe_opa_cache_0_vs_secrets_neg_0_0",
            "C02_137_probe_opa_cache_0_vs_secrets_pos_0_0",
            "C02_138_probe_opa_cache_0_vs_exit_code_neg_0_0",
            "C02_139_probe_opa_cache_18_vs_units_18_0",
            "C02_140_probe_rego_line211_fullwidth_dot_uff0e",
            "C02_141_probe_rego_line211_fullwidth_slash_uff0f",
            "C02_142_probe_rego_line211_fullwidth_backslash_uff3c",
            "C02_143_probe_rego_line211_two_dot_leader_u2025",
            "C02_144_probe_shared_fn_code_pr_omitted_telemetry",
            "C02_145_probe_shared_fn_code_pr_null_telemetry",
            "C02_146_probe_wire_lone_high_surrogate_ud800_path",
            "C02_147_probe_wire_lone_low_surrogate_udfff_path",
            "C02_148_probe_wire_reversed_surrogates_udc00_ud800",
            "C02_149_probe_wire_1e309_overflow_in_extra_field",
            "C02_150_probe_shared_fp_tilde_q2_2027_md",
        ):
            fv = fresh_raw_lookup[pid]
            v21_cases.append((fv.id, "v2_1_R1_R5_fresh", fv.expected_verdict, fv.raw_bytes))

        def _eval_v21_item(idx_item: tuple[int, tuple[str, str, str, bytes]]) -> PairEvaluation:
            idx, (vid, fam, expected, raw_b) = idx_item
            scratch = tmp_root / f"v21_{idx:03d}_{vid}.json"
            py_res = eval_python_gatekeeper_v2_1_proposal(raw_b)
            opa_res = eval_strict_json_plus_opa_v123(
                opa_exe,
                raw_b,
                scratch,
                strict_builtin_errors=True,
                rego_path=v21.REGO_V2_1_PROPOSAL_PATH,
                use_v2_1_wire_loader=True,
            )
            return PairEvaluation(
                id=vid,
                corpus="v2_1_proposal",
                family=fam,
                expected_verdict=expected,
                py_res=py_res,
                opa_res=opa_res,
                cli_verdict=None,
                py_confusion=_confusion(expected, py_res.verdict),
                opa_confusion=_confusion(expected, opa_res.verdict),
                parity_match=(py_res.verdict == opa_res.verdict),
            )

        t_v21_wall = time.perf_counter()
        with ThreadPoolExecutor(max_workers=12) as pool:
            v21_evals = list(pool.map(_eval_v21_item, enumerate(v21_cases)))
        v21_wall_ms = round((time.perf_counter() - t_v21_wall) * 1000.0, 2)
        v21_map = {e.id: e for e in v21_evals}

        return {
            "opa_check_rc": chk_proc.returncode,
            "opa_check_stderr": _scrub_paths(chk_proc.stderr.strip()),
            "opa_check_ms": chk_ms,
            "strict_builtin_valid_probe": strict_valid_res,
            "adv02_raw_map": adv_raw_map,
            "adv02_v2_effective_map": {e.id: e for e in adv_effective_list},
            "fresh_map": fresh_map,
            "v21_opa_check_rc": v21_chk_proc.returncode,
            "v21_opa_check_stderr": _scrub_paths(v21_chk_proc.stderr.strip()),
            "v21_opa_check_ms": v21_chk_ms,
            "v21_map": v21_map,
            "metrics": _compile_metrics_json(
                opa_exe=opa_exe,
                chk_rc=chk_proc.returncode,
                chk_ms=chk_ms,
                strict_probe=strict_valid_res,
                adv_raw_list=[adv_raw_map[v.id] for v in adv02_vectors],
                adv_eff_list=adv_effective_list,
                fresh_list=fresh_list,
                fresh_conv134_list=fresh_conv134_list,
                wall_ms=wall_ms,
                v21_chk_rc=v21_chk_proc.returncode,
                v21_chk_ms=v21_chk_ms,
                v21_evals=v21_evals,
                v21_wall_ms=v21_wall_ms,
            ),
        }
    finally:
        _rmtree_ntfs_safe(tmp_root)


def _summarize_group(items: list[PairEvaluation]) -> dict[str, Any]:
    py_c = [e.py_confusion for e in items]
    opa_c = [e.opa_confusion for e in items]
    py_lat = [e.py_res.elapsed_ms for e in items]
    opa_lat = [e.opa_res.elapsed_ms for e in items if not e.opa_res.wire_rejected]
    mismatches = [e for e in items if not e.parity_match]
    return {
        "total": len(items),
        "normative_allow": sum(1 for e in items if e.expected_verdict == "ALLOW"),
        "normative_deny": sum(1 for e in items if e.expected_verdict == "DENY"),
        "parity_matches": len(items) - len(mismatches),
        "parity_mismatches": len(mismatches),
        "parity_rate_percent": round(((len(items) - len(mismatches)) / len(items)) * 100.0, 4) if items else 100.0,
        "python_gatekeeper_v2": {
            "TP": py_c.count("TP"),
            "TN": py_c.count("TN"),
            "FP": py_c.count("FP"),
            "FN": py_c.count("FN"),
            "crashes": sum(1 for e in items if e.py_res.crashed),
            "mean_ms": round(statistics.mean(py_lat), 4) if py_lat else 0.0,
            "median_ms": round(statistics.median(py_lat), 4) if py_lat else 0.0,
            "p95_ms": round(sorted(py_lat)[min(len(py_lat) - 1, int(len(py_lat) * 0.95))], 4) if py_lat else 0.0,
            "total_cpu_ms": round(sum(py_lat), 3),
        },
        "strict_json_plus_opa_v1_23_0_default": {
            "TP": opa_c.count("TP"),
            "TN": opa_c.count("TN"),
            "FP": opa_c.count("FP"),
            "FN": opa_c.count("FN"),
            "wire_gated_before_opa": sum(1 for e in items if e.opa_res.wire_rejected),
            "opa_subprocesses_run": len(opa_lat),
            "mean_opa_subprocess_ms": round(statistics.mean(opa_lat), 2) if opa_lat else 0.0,
            "median_opa_subprocess_ms": round(statistics.median(opa_lat), 2) if opa_lat else 0.0,
            "p95_opa_subprocess_ms": round(sorted(opa_lat)[min(len(opa_lat) - 1, int(len(opa_lat) * 0.95))], 2) if opa_lat else 0.0,
            "total_opa_subprocess_ms": round(sum(opa_lat), 2),
        },
        "mismatch_ids": [e.id for e in mismatches],
        "py_fp_ids": [e.id for e in items if e.py_confusion == "FP"],
        "py_fn_ids": [e.id for e in items if e.py_confusion == "FN"],
        "opa_fp_ids": [e.id for e in items if e.opa_confusion == "FP"],
        "opa_fn_ids": [e.id for e in items if e.opa_confusion == "FN"],
    }


def _compile_metrics_json(
    opa_exe: Path,
    chk_rc: int,
    chk_ms: float,
    strict_probe: EngineResult,
    adv_raw_list: list[PairEvaluation],
    adv_eff_list: list[PairEvaluation],
    fresh_list: list[PairEvaluation],
    fresh_conv134_list: list[PairEvaluation],
    wall_ms: float,
    v21_chk_rc: int,
    v21_chk_ms: float,
    v21_evals: list[PairEvaluation],
    v21_wall_ms: float,
) -> dict[str, Any]:
    opa_ver = subprocess.run([str(opa_exe), "version"], capture_output=True, text=True, encoding="utf-8", check=False)
    ver_line = opa_ver.stdout.splitlines()[0].strip() if opa_ver.stdout else "unknown"

    residual_details = []
    for e in [*adv_eff_list, *fresh_list]:
        if (not e.parity_match) or e.py_confusion in ("FP", "FN") or e.opa_confusion in ("FP", "FN"):
            residual_details.append(
                {
                    "id": e.id,
                    "corpus": e.corpus,
                    "family": e.family,
                    "expected": e.expected_verdict,
                    "python_verdict": e.py_res.verdict,
                    "python_detail": e.py_res.detail,
                    "opa_verdict": e.opa_res.verdict,
                    "opa_detail": e.opa_res.detail,
                    "parity_match": e.parity_match,
                    "py_confusion": e.py_confusion,
                    "opa_confusion": e.opa_confusion,
                }
            )

    return {
        "suite_id": "c02_rego_opa_json_parity_fresh_params",
        "wave": "Wave 3B — Convergence with Fresh Parameters",
        "reviewer": "Conv02",
        "branch": "smard-agent-flow-lulaby-adr-tests",
        "epistemic_marking": {
            "statement_status": "Medição direta e dedução formal verificada por oráculo real",
            "source_authority": "Primária direta (execução real de Python 3.14.7 em smard_gatekeeper.py v2 e binário oficial opa.exe v1.23.0 sobre smard_pr_gate.rego v2 e proposta v2.1 no Windows 11 NTFS)",
            "inferential_mode": "Dedutivo e experimental controlado sem mocks sobre 240 vetores Adv02 + 150 novos vetores parametrizados inéditos + 27 casos de remediação v2.1 sob --strict-builtin-errors",
            "strength_of_support": "Muito alta",
            "verification_state": "Reproduzido e corroborado: eliminação de içamento SSA, coerção booleana, listas heterogêneas, chaves duplicadas em 3 níveis e UTF-8 BOM; 6 defeitos residuais reais (R1..R6, incluindo R6 divergência >2^63-1 entre Python BigInt e OPA round()) medidos em protocol/* v2 e integralmente fechados (100% paridade, FP=0, FN=0, 0 crashes sob --strict-builtin-errors) pela proposta v2.1 na pasta c02_.../",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python_version": platform.python_version(),
            "pytest_version": pytest.__version__,
            "opa_version": ver_line,
            "opa_license_spdx": "Apache-2.0",
            "python_license_spdx": "PSF-2.0",
            "pytest_license_spdx": "MIT",
            "opa_sha256": sha256_file(opa_exe),
            "gatekeeper_v2_sha256": sha256_file(GATEKEEPER_PY),
            "rego_v2_sha256": sha256_file(REGO_DISK_PATH),
            "proposal_v2_1_py_sha256": sha256_file(SUITE_DIR / "smard_json_parity_v2_1_proposal.py"),
            "proposal_v2_1_rego_sha256": sha256_file(v21.REGO_V2_1_PROPOSAL_PATH),
        },
        "static_rego_compilation": {
            "opa_check_strict_exit_code": chk_rc,
            "opa_check_strict_elapsed_ms": chk_ms,
            "opa_eval_strict_builtin_errors_on_valid_pr": {
                "returncode": strict_probe.returncode,
                "verdict": strict_probe.verdict,
                "crashed_with_builtin_error": strict_probe.crashed,
                "detail": strict_probe.detail,
                "elapsed_ms": strict_probe.elapsed_ms,
            },
        },
        "parallel_benchmark_wall_ms": wall_ms,
        "corpora_summaries": {
            "adv02_240_raw_v1_wire": _summarize_group(adv_raw_list),
            "adv02_240_v2_schema_aligned": _summarize_group(adv_eff_list),
            "fresh_134_converged_families_cf01_cf05": _summarize_group(fresh_conv134_list),
            "fresh_150_full_corpus_cf01_cf06": _summarize_group(fresh_list),
        },
        "v2_1_remediation_proposal": {
            "max_safe_int_rfc8259_s6": v21.MAX_SAFE_INT,
            "opa_check_strict_exit_code": v21_chk_rc,
            "opa_check_strict_elapsed_ms": v21_chk_ms,
            "strict_builtin_errors_enabled": True,
            "parallel_wall_ms": v21_wall_ms,
            "summary": _summarize_group(v21_evals),
            "opa_crashes": sum(1 for e in v21_evals if e.opa_res.crashed),
        },
        "residual_anomalies_catalog": residual_details,
    }


@pytest.fixture(scope="module")
def convergence_results() -> dict[str, Any]:
    return run_full_convergence_benchmark()


def test_opa_check_strict_passes_exit_zero_and_digests_intact(convergence_results: dict[str, Any]) -> None:
    """Task 2.1: `opa.exe check --strict protocol/policy/smard_pr_gate.rego` exits 0 cleanly."""
    assert convergence_results["opa_check_rc"] == 0, convergence_results["opa_check_stderr"]
    assert convergence_results["opa_check_stderr"] == ""
    env = convergence_results["metrics"]["environment"]
    assert env["python_version"] == "3.14.7"
    assert "1.23.0" in env["opa_version"]


def test_adv02_remediated_attack_families_100pct_parity(convergence_results: dict[str, Any]) -> None:
    """Task 2.2: Verify 100% parity (0 divergences, FP=0, FN=0) across all Wave 3A remediated Adv02 families:
    missing keys, Rego SSA hoisting, `'0' > 0`, `true` vs `1`, tampered `min_diff_coverage_percent`,
    `count({}) == 0`, huge floats/ints (`10**310`), duplicate keys, UTF-16LE/UTF-8 BOM, YAML trailing commas,
    UNC SMB paths, and Unicode Long-S casefold.
    """
    eff_map: dict[str, PairEvaluation] = convergence_results["adv02_v2_effective_map"]

    # Exclude only the 4 empirically proven residual Adv02 items pinned in `test_adv02_residual_v2_defects_pinned`
    known_residual_adv02 = {
        "F03_exit_code_float_0_0",
        "F03_exit_code_float_neg_0_0",
        "F06_telemetry_non_dict_null",
        "F01_26_fp_tilde_quarter_doc",
    }
    checked = 0
    for vid, ev in eff_map.items():
        if vid in known_residual_adv02:
            continue
        checked += 1
        assert ev.parity_match, f"Unexpected Python/OPA divergence on {vid}: py={ev.py_res} opa={ev.opa_res}"
        assert ev.py_confusion in ("TP", "TN"), f"Unexpected Python {ev.py_confusion} on {vid}: {ev.py_res.detail}"
        assert ev.opa_confusion in ("TP", "TN"), f"Unexpected OPA {ev.opa_confusion} on {vid}: {ev.opa_res.detail}"
        if ev.cli_verdict is not None:
            assert ev.cli_verdict == ev.py_res.verdict, f"CLI verify-bundle diverged from library on {vid}"
    assert checked == 236


def test_adv02_residual_v2_defects_pinned(convergence_results: dict[str, Any]) -> None:
    """Pin the exact 4 residual Adv02 anomalies remaining in unmodified protocol/* v2."""
    eff_map: dict[str, PairEvaluation] = convergence_results["adv02_v2_effective_map"]

    # 1. OPA v1.23.0 virtual-cache memoization collision (`secrets_leaked: 0` caches `is_strict_int(0) -> true` for `0.0`/`-0.0`)
    for vid in ("F03_exit_code_float_0_0", "F03_exit_code_float_neg_0_0"):
        ev = eff_map[vid]
        assert ev.py_res.verdict == "DENY" and ev.py_confusion == "TP"
        assert ev.opa_res.verdict == "ALLOW" and ev.opa_confusion == "FN"
        assert ev.parity_match is False

    # 2. Shared FN when `scanner_telemetry` is null on a code PR
    ev_null_tel = eff_map["F06_telemetry_non_dict_null"]
    assert ev_null_tel.py_res.verdict == "ALLOW" and ev_null_tel.py_confusion == "FN"
    assert ev_null_tel.opa_res.verdict == "ALLOW" and ev_null_tel.opa_confusion == "FN"

    # 3. Shared FP on legitimate `docs/q1~2026.md` (`len('q1~2026') == 7 <= 8` matches NTFS_SHORTNAME_SEG_RE)
    ev_tilde = eff_map["F01_26_fp_tilde_quarter_doc"]
    assert ev_tilde.py_res.verdict == "DENY" and ev_tilde.py_confusion == "FP"
    assert ev_tilde.opa_res.verdict == "DENY" and ev_tilde.opa_confusion == "FP"


@pytest.mark.parametrize("vec_id", CONVERGED_134_IDS)
def test_134_fresh_converged_bundles_100pct_parity_zero_fp_zero_fn(
    vec_id: str,
    convergence_results: dict[str, Any],
) -> None:
    """Task 3: Verify 100% parity (FP=0, FN=0, 0 divergences) across all 134 fresh bundles in CF01..CF05."""
    ev: PairEvaluation = convergence_results["fresh_map"][vec_id]
    assert ev.py_res.crashed is False, f"Python crashed on {vec_id}: {ev.py_res.detail}"
    assert ev.parity_match is True, f"Parity mismatch on {vec_id}: py={ev.py_res} opa={ev.opa_res}"
    assert ev.py_confusion in ("TP", "TN"), f"Python {ev.py_confusion} on {vec_id}: {ev.py_res.detail}"
    assert ev.opa_confusion in ("TP", "TN"), f"OPA {ev.opa_confusion} on {vec_id}: {ev.opa_res.detail}"
    if ev.cli_verdict is not None:
        assert ev.cli_verdict == ev.py_res.verdict


def test_16_fresh_wave3b_residual_probes_and_strict_builtin_audit(convergence_results: dict[str, Any]) -> None:
    """Audit the 16 novel Wave 3B diagnostic vectors (R1..R6: C02_011 + C02_136..C02_150) and `--strict-builtin-errors` RE2 bug."""
    fresh_map: dict[str, PairEvaluation] = convergence_results["fresh_map"]

    # smard_pr_gate.rego:211 raw backtick `[\uff0e...]` crashes `--strict-builtin-errors` on valid PRs
    strict_probe: EngineResult = convergence_results["strict_builtin_valid_probe"]
    assert strict_probe.returncode == 2
    assert strict_probe.crashed is True
    assert "invalid escape sequence" in strict_probe.detail

    # R6 (newly discovered in C02_011): OPA v1.23.0 `round(2^64 + 1) == 2^64 != 2^64 + 1` -> DENY (FP) vs Python ALLOW (TN)
    ev_r6 = fresh_map["C02_011_units_uint64_plus_2"]
    assert ev_r6.py_res.verdict == "ALLOW" and ev_r6.py_confusion == "TN"
    assert ev_r6.opa_res.verdict == "DENY" and ev_r6.opa_confusion == "FP"
    assert ev_r6.parity_match is False
    assert "must be a strict integer" in ev_r6.opa_res.detail

    # C02_136..C02_139: OPA virtual-cache collision (`0 == -0.0`, `0 == 0.0`, `18 == 18.0`)
    for vid in (
        "C02_136_probe_opa_cache_0_vs_secrets_neg_0_0",
        "C02_137_probe_opa_cache_0_vs_secrets_pos_0_0",
        "C02_138_probe_opa_cache_0_vs_exit_code_neg_0_0",
        "C02_139_probe_opa_cache_18_vs_units_18_0",
    ):
        ev = fresh_map[vid]
        assert ev.py_res.verdict == "DENY" and ev.opa_res.verdict == "ALLOW"
        assert ev.parity_match is False and ev.opa_confusion == "FN"

    # C02_140..C02_143: Rego line 211 RE2 bug silently passes fullwidth dots/slashes in default `opa eval`
    for vid in (
        "C02_140_probe_rego_line211_fullwidth_dot_uff0e",
        "C02_141_probe_rego_line211_fullwidth_slash_uff0f",
        "C02_142_probe_rego_line211_fullwidth_backslash_uff3c",
        "C02_143_probe_rego_line211_two_dot_leader_u2025",
    ):
        ev = fresh_map[vid]
        assert ev.py_res.verdict == "DENY" and ev.opa_res.verdict == "ALLOW"
        assert ev.parity_match is False and ev.opa_confusion == "FN"

    # C02_144..C02_149: Shared FNs (missing/null scanner_telemetry on code PRs, lone UTF-16 surrogates, extra 1e309)
    for vid in (
        "C02_144_probe_shared_fn_code_pr_omitted_telemetry",
        "C02_145_probe_shared_fn_code_pr_null_telemetry",
        "C02_146_probe_wire_lone_high_surrogate_ud800_path",
        "C02_147_probe_wire_lone_low_surrogate_udfff_path",
        "C02_148_probe_wire_reversed_surrogates_udc00_ud800",
        "C02_149_probe_wire_1e309_overflow_in_extra_field",
    ):
        ev = fresh_map[vid]
        assert ev.py_res.verdict == "ALLOW" and ev.opa_res.verdict == "ALLOW"
        assert ev.py_confusion == "FN" and ev.opa_confusion == "FN"

    # C02_150: Shared FP on `docs/q2~2027.md`
    ev_fp = fresh_map["C02_150_probe_shared_fp_tilde_q2_2027_md"]
    assert ev_fp.py_res.verdict == "DENY" and ev_fp.opa_res.verdict == "DENY"
    assert ev_fp.py_confusion == "FP" and ev_fp.opa_confusion == "FP"


def test_v2_1_proposal_closes_all_6_residual_defects_with_max_safe_int_100pct_parity(
    convergence_results: dict[str, Any],
) -> None:
    """Verify proposed v2.1 guard (MAX_SAFE_INT=2^53-1 + fixes R1..R6) achieves 100% parity, FP=0, FN=0 under --strict-builtin-errors."""
    assert convergence_results["v21_opa_check_rc"] == 0, convergence_results["v21_opa_check_stderr"]
    v21_map: dict[str, PairEvaluation] = convergence_results["v21_map"]
    assert len(v21_map) == 27
    for vid, ev in v21_map.items():
        assert ev.py_res.crashed is False, f"v2.1 Python crashed on {vid}: {ev.py_res.detail}"
        assert ev.opa_res.crashed is False, f"v2.1 OPA --strict-builtin-errors crashed on {vid}: {ev.opa_res.detail}"
        assert ev.parity_match is True, f"v2.1 parity mismatch on {vid}: py={ev.py_res} opa={ev.opa_res}"
        assert ev.py_confusion in ("TP", "TN"), f"v2.1 Python {ev.py_confusion} on {vid}: {ev.py_res.detail}"
        assert ev.opa_confusion in ("TP", "TN"), f"v2.1 OPA {ev.opa_confusion} on {vid}: {ev.opa_res.detail}"


def test_deterministic_reexecution_invariance(convergence_results: dict[str, Any]) -> None:
    """Task 4: Re-evaluate a representative subset across all 6 fresh families to confirm 100% determinism."""
    opa_exe = resolve_opa_binary()
    fresh_map: dict[str, PairEvaluation] = convergence_results["fresh_map"]
    sample_ids = [
        "C02_001_root_signed_80_0_exact_threshold",
        "C02_008_units_2pow53_plus_1",
        "C02_026_cov_79_9999999999999_below_80_0",
        "C02_051_dup3_hr_audit_signer",
        "C02_086_ligature_fl_workflows",
        "C02_121_maximal_all_articles_simultaneous_breach",
        "C02_136_probe_opa_cache_0_vs_secrets_neg_0_0",
        "C02_140_probe_rego_line211_fullwidth_dot_uff0e",
    ]
    vec_lookup = {v.id: v for v in FRESH_150_VECTORS}
    tmp_dir = _mk_scratch_dir("conv02_det_")
    try:
        for sid in sample_ids:
            v = vec_lookup[sid]
            first = fresh_map[sid]
            second_py = eval_python_gatekeeper_v2(v.raw_bytes)
            second_opa = eval_strict_json_plus_opa_v123(opa_exe, v.raw_bytes, tmp_dir / f"{sid}.json")
            assert (first.py_res.verdict, first.py_res.detail) == (second_py.verdict, second_py.detail)
            assert (first.opa_res.verdict, first.opa_res.detail) == (second_opa.verdict, second_opa.detail)
    finally:
        _rmtree_ntfs_safe(tmp_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Conv02 Wave 3B convergence & fresh-parameter benchmark.")
    ap.add_argument("--emit-metrics", action="store_true", help="Write JSON telemetry to metrics/")
    args = ap.parse_args()

    res = run_full_convergence_benchmark()
    metrics = res["metrics"]
    if args.emit_metrics:
        METRICS_OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_OUT_PATH.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(metrics["corpora_summaries"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
