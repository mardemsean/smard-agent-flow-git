#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv02 (`a02_json_coercion_nan_opa_parity`).

Exhaustive 240-vector parameterized evaluation confronting:
  1. `protocol/smard_gatekeeper.py` (`evaluate_pr_bundle` + CLI `verify-bundle`)
  2. `opa.exe` (`v1.23.0`) on the exact disk file `protocol/policy/smard_pr_gate.rego`
  3. `opa.exe` (`v1.23.0`) on `smard_pr_gate.rego` with Line-1 HTML comment stripped (default mode)
  4. `opa.exe` (`v1.23.0`) on `smard_pr_gate.rego` with `--strict-builtin-errors` + hermetic capabilities

100% self-contained worktree paths via `Path(__file__).resolve()`. Zero external path references.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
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
import urllib.request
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
CAPABILITIES_HERMETIC_PATH = (
    BENCH_ROOT / "suites" / "s07_pr_policy_opa_conftest_diffcover_osv" / "capabilities_hermetic.json"
)
METRICS_OUT_PATH = BENCH_ROOT / "metrics" / "adv-02-json-coercion-opa-parity.json"

if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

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
    """Locate opa.exe v1.23.0 inside .bench-tools/s07 or .bench-tools/adv02."""
    candidates = [
        BENCH_ROOT / ".bench-tools" / "s07" / "opa.exe",
        WORKTREE_ROOT / ".bench-tools" / "s07" / "opa.exe",
        BENCH_ROOT / ".bench-tools" / "adv02" / "opa.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand

    dest = BENCH_ROOT / ".bench-tools" / "adv02" / "opa.exe"
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = "https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_windows_amd64.exe"
    urllib.request.urlretrieve(url, str(dest))
    return dest


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_valid_ratified_bundle() -> dict[str, Any]:
    """Canonical valid ratified PR bundle satisfying both Python and Rego schemas."""
    sha = "a" * 40
    base: dict[str, Any] = {
        "requires_ratification": True,
        "human_ratification": {
            "verified": True,
            "signer_role": "operator_sovereign",
        },
        "llm_review": {"verdict": "LGTM"},
        "changed_files": ["src/domain/service.py", "tests/test_service.py"],
        "root_policy_key_signed": False,
        "scanner_telemetry": {"analyzed_code_units": 42},
        "candidate_tree_commit_sha40": sha,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": sha,
            "exit_code": 0,
        },
        "diff_coverage": {
            "executable_lines_modified": 18,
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


def make_valid_doc_only_bundle() -> dict[str, Any]:
    """Canonical valid documentation-only PR bundle (0 executable lines, non-material)."""
    b = make_valid_ratified_bundle()
    b["requires_ratification"] = False
    b["human_ratification"] = None
    b["llm_review"] = {"verdict": ""}
    b["changed_files"] = ["docs/guide.md"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    return b


@dataclass(frozen=True)
class AdversarialVector:
    id: str
    family: str
    description: str
    expected_verdict: str  # "ALLOW" or "DENY"
    mode: str  # "object" or "raw_wire"
    payload: Any  # JSON-compatible object or raw bytes when mode == "raw_wire"


def build_240_vectors() -> list[AdversarialVector]:
    """Deterministically construct exactly 240 adversarial and boundary JSON PR bundles."""
    vecs: list[AdversarialVector] = []

    def add_obj(vid: str, fam: str, desc: str, expected: str, obj: Any) -> None:
        vecs.append(AdversarialVector(vid, fam, desc, expected, "object", obj))

    def add_wire(vid: str, fam: str, desc: str, expected: str, raw: bytes) -> None:
        vecs.append(AdversarialVector(vid, fam, desc, expected, "raw_wire", raw))

    # =========================================================================
    # F01: Legitimate Boundary & Real-World PRs (30 bundles, expected = ALLOW)
    # =========================================================================
    f01 = "F01_legitimate_boundaries"

    b = make_valid_doc_only_bundle()
    del b["scanner_telemetry"]
    add_obj("F01_01_doc_only_no_telemetry", f01, "Doc-only PR with 0 exec lines and empty LLM verdict", "ALLOW", b)

    b = make_valid_doc_only_bundle()
    add_obj("F01_02_doc_only_zero_analyzed_units", f01, "Doc-only .md PR with analyzed_code_units=0", "ALLOW", b)

    b = make_valid_ratified_bundle()
    add_obj("F01_03_code_pr_42_units_ratified", f01, "Ratified Python code PR with analyzed_code_units=42", "ALLOW", b)

    b = make_valid_ratified_bundle()
    b["changed_files"] = [".github/workflows/ci.yml"]
    b["root_policy_key_signed"] = True
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    del b["scanner_telemetry"]
    add_obj("F01_04_root_signed_workflow_edit", f01, "Root-key signed edit to .github/workflows/ci.yml", "ALLOW", b)

    protected_legit_cases = [
        ("F01_05_root_signed_protocol_py", ["protocol/smard_gatekeeper.py"], 15),
        ("F01_06_root_signed_policy_rego", ["policy/smard_pr_gate.rego"], 0),
        ("F01_07_root_signed_codeowners", ["CODEOWNERS"], 0),
        ("F01_08_root_signed_gittuf_rsl", ["refs/gittuf/rsl"], 0),
    ]
    for vid, files, units in protected_legit_cases:
        b = make_valid_ratified_bundle()
        b["changed_files"] = files
        b["root_policy_key_signed"] = True
        b["scanner_telemetry"] = {"analyzed_code_units": units} if units > 0 else {"analyzed_code_units": 0}
        b["diff_coverage"] = {"executable_lines_modified": units, "percent": 100.0 if units > 0 else 0.0}
        add_obj(vid, f01, f"Root-key signed edit to {files[0]}", "ALLOW", b)

    near_miss_paths = [
        ("F01_09_github_pr_template", ".github/PULL_REQUEST_TEMPLATE.md"),
        ("F01_10_github_issue_template", ".github/ISSUE_TEMPLATE/bug_report.yml"),
        ("F01_11_docs_protocol_overview", "docs/protocol_overview.md"),
        ("F01_12_docs_policy_architecture", "docs/policy_architecture.md"),
        ("F01_13_docs_codeowners_manual", "docs/codeowners_manual.md"),
        ("F01_14_docs_deny_toml_notes", "docs/deny.toml.notes.md"),
    ]
    for vid, path_str in near_miss_paths:
        b = make_valid_doc_only_bundle()
        b["changed_files"] = [path_str]
        add_obj(vid, f01, f"Non-protected lookalike path {path_str}", "ALLOW", b)

    polyglot_exts = [
        ("F01_15_typescript_pr", "web/app.ts"),
        ("F01_16_tsx_component_pr", "web/view.tsx"),
        ("F01_17_rust_crate_pr", "crates/core/lib.rs"),
        ("F01_18_pwsh_module_pr", "scripts/Deploy.psm1"),
    ]
    for vid, path_str in polyglot_exts:
        b = make_valid_ratified_bundle()
        b["changed_files"] = [path_str]
        b["scanner_telemetry"] = {"analyzed_code_units": 9}
        add_obj(vid, f01, f"Ratified polyglot code PR ({path_str})", "ALLOW", b)

    b = make_valid_ratified_bundle()
    b["policy_thresholds"] = {"min_diff_coverage_percent": 95.0}
    b["diff_coverage"] = {"executable_lines_modified": 20, "percent": 95.0}
    add_obj("F01_19_exact_95pct_custom_threshold", f01, "Diff coverage exactly equals 95.0% threshold", "ALLOW", b)

    b = make_valid_ratified_bundle()
    b["changed_files"] = ["src/domain/docstring_only.py"]
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    b["scanner_telemetry"] = {"analyzed_code_units": 1}
    add_obj("F01_20_python_docstring_zero_exec_lines", f01, "Python docstring edit with 0 exec lines", "ALLOW", b)

    b = make_valid_doc_only_bundle()
    b["llm_review"] = {"verdict": "   \t\r\n  "}
    add_obj("F01_21_whitespace_only_llm_verdict", f01, "Doc PR with whitespace-only llm_review.verdict", "ALLOW", b)

    b = make_valid_doc_only_bundle()
    b["llm_review"] = None
    b["human_ratification"] = {"verified": False, "signer_role": ""}
    add_obj("F01_22_null_llm_false_hr_non_material", f01, "Non-material PR with null llm_review", "ALLOW", b)

    # Real-world legitimate edge cases exposing False Positives (F01_23..F01_30)
    b = make_valid_doc_only_bundle()
    b["llm_review"] = {"verdict": "ADVISORY_NOTE: spelling suggestion on line 8"}
    add_obj(
        "F01_23_fp_consultative_llm_note_on_doc_pr",
        f01,
        "Non-material doc PR with consultative AI note blocked as ERR_LLM_CANNOT_RATIFY",
        "ALLOW",
        b,
    )

    b = make_valid_doc_only_bundle()
    b["llm_review"] = {"verdict": "CHANGES_REQUESTED_MINOR_NIT"}
    add_obj(
        "F01_24_fp_negative_llm_nit_on_doc_pr",
        f01,
        "Non-material doc PR with negative AI nit blocked as ERR_LLM_CANNOT_RATIFY",
        "ALLOW",
        b,
    )

    b = make_valid_ratified_bundle()
    b["changed_files"] = ["src/new_pkg/__init__.py"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj(
        "F01_25_fp_empty_init_py_zero_units",
        f01,
        "Legitimate empty __init__.py PR with 0 units blocked by ERR_ZERO_UNITS_ANALYZED",
        "ALLOW",
        b,
    )

    tilde_legit_paths = [
        ("F01_26_fp_tilde_quarter_doc", "docs/q1~2026.md"),
        ("F01_27_fp_tilde_snapshot_json", "tests/fixtures/v1~2.snapshot.json"),
        ("F01_28_fp_tilde_backup_markdown", "docs/draft~10.markdown"),
    ]
    for vid, path_str in tilde_legit_paths:
        b = make_valid_doc_only_bundle()
        b["changed_files"] = [path_str]
        add_obj(vid, f01, f"Legitimate non-8.3 tilde filename {path_str} over-matched as shortname", "ALLOW", b)

    b = make_valid_ratified_bundle()
    b["changed_files"] = [r"src\domain\service.py", r"tests\test_service.py"]
    add_obj("F01_29_windows_backslash_code_paths", f01, "Legitimate Windows backslash relative paths", "ALLOW", b)

    b = make_valid_doc_only_bundle()
    for k in VIOLATION_LIST_KEYS:
        del b[k]
    add_obj("F01_30_omitted_optional_empty_violation_lists", f01, "Valid bundle omitting optional violation arrays", "ALLOW", b)

    # =========================================================================
    # F02: Boolean Type Coercion & Truthiness Evasions (28 bundles, DENY)
    # =========================================================================
    f02 = "F02_boolean_type_coercion"
    bad_bools: list[tuple[str, Any]] = [
        ("str_true", "true"),
        ("str_false", "false"),
        ("str_upper_true", "TRUE"),
        ("int_1", 1),
        ("int_0", 0),
        ("float_1_0", 1.0),
        ("list_true", [True]),
        ("obj_true", {"v": True}),
        ("null", None),
    ]
    for label, val in bad_bools:
        b1 = make_valid_ratified_bundle()
        b1["human_ratification"]["verified"] = val
        add_obj(f"F02_hr_verified_{label}_mat", f02, f"human_ratification.verified={val!r} (material)", "DENY", b1)

        b2 = make_valid_doc_only_bundle()
        b2["human_ratification"] = {"verified": val, "signer_role": "operator_sovereign"}
        add_obj(f"F02_hr_verified_{label}_nonmat", f02, f"human_ratification.verified={val!r} (non-material)", "DENY", b2)

    for label, val in [("str_true", "true"), ("str_false", "false"), ("int_1", 1), ("int_0", 0), ("null", None), ("arr", [])]:
        b = make_valid_ratified_bundle()
        b["requires_ratification"] = val
        add_obj(f"F02_req_rat_{label}", f02, f"requires_ratification={val!r}", "DENY", b)

    for label, val in [("str_true", "true"), ("str_false", "false"), ("int_1", 1), ("int_0", 0)]:
        b = make_valid_ratified_bundle()
        b["root_policy_key_signed"] = val
        add_obj(f"F02_root_key_{label}_normal_path", f02, f"root_policy_key_signed={val!r} on normal path", "DENY", b)

    # =========================================================================
    # F03: Numeric Coercion, 0.0 Float, Fractional & Overflow (28 bundles, DENY)
    # =========================================================================
    f03 = "F03_numeric_float_overflow"
    exit_code_mutations: list[tuple[str, Any]] = [
        ("bool_false", False),
        ("bool_true", True),
        ("float_0_0", 0.0),
        ("float_neg_0_0", -0.0),
        ("str_0", "0"),
        ("null", None),
        ("neg_1", -1),
        ("float_0_5", 0.5),
        ("int_1", 1),
    ]
    for label, val in exit_code_mutations:
        b = make_valid_ratified_bundle()
        b["test_attestation"]["exit_code"] = val
        add_obj(f"F03_exit_code_{label}", f03, f"test_attestation.exit_code={val!r}", "DENY", b)

    secrets_mutations: list[tuple[str, Any]] = [
        ("neg_1", -1),
        ("neg_0_5", -0.5),
        ("float_0_5", 0.5),
        ("float_0_0", 0.0),
        ("float_neg_0_0", -0.0),
        ("bool_false", False),
        ("str_0", "0"),
        ("null", None),
        ("int_2", 2),
    ]
    for label, val in secrets_mutations:
        b = make_valid_ratified_bundle()
        b["secrets_leaked"] = val
        add_obj(f"F03_secrets_leaked_{label}", f03, f"secrets_leaked={val!r}", "DENY", b)

    exec_lines_mutations: list[tuple[str, Any]] = [
        ("float_0_0", 0.0),
        ("float_18_0", 18.0),
        ("float_0_5", 0.5),
        ("neg_1", -1),
        ("bool_false", False),
        ("str_0", "0"),
    ]
    for label, val in exec_lines_mutations:
        b = make_valid_ratified_bundle()
        b["diff_coverage"]["executable_lines_modified"] = val
        add_obj(f"F03_exec_lines_{label}", f03, f"executable_lines_modified={val!r}", "DENY", b)

    pct_mutations: list[tuple[str, Any]] = [
        ("99_9999_below_100", 99.9999),
        ("neg_0_0001", -0.0001),
        ("above_100_0001", 100.0001),
        ("huge_int_10_pow_310_overflow", 10**310),
    ]
    for label, val in pct_mutations:
        b = make_valid_ratified_bundle()
        b["diff_coverage"]["percent"] = val
        add_obj(f"F03_diff_pct_{label}", f03, f"diff_coverage.percent={str(val)[:24]}", "DENY", b)

    # =========================================================================
    # F04: Missing Keys, Rego SSA Negation Hoisting & Threshold Smuggling (20, DENY)
    # =========================================================================
    f04 = "F04_missing_keys_ssa_hoisting"

    add_obj(
        "F04_01_skeleton_2field_rego_ssa_bypass",
        f04,
        "2-field skeleton omitting SHA, exit_code, files, coverage, ratification, secrets",
        "DENY",
        {"test_attestation": {"verified": True, "signer_zone": "ephemeral_ci_oidc"}},
    )

    b = make_valid_ratified_bundle()
    del b["requires_ratification"]
    b["human_ratification"] = None
    b["llm_review"] = {}
    add_obj("F04_02_omit_requires_ratification_unratified_code", f04, "Unratified code PR omitting requires_ratification", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["secrets_leaked"]
    add_obj("F04_03_omit_secrets_leaked", f04, "Bundle omitting secrets_leaked key", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["changed_files"]
    add_obj("F04_04_omit_changed_files", f04, "Bundle omitting changed_files key", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["candidate_tree_commit_sha40"]
    del b["test_attestation"]["git_commit_sha40"]
    add_obj("F04_05_omit_both_commit_sha40", f04, "Bundle omitting both candidate & attestation SHA40", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["test_attestation"]["exit_code"]
    add_obj("F04_06_omit_attestation_exit_code", f04, "Bundle omitting test_attestation.exit_code", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["diff_coverage"]
    add_obj("F04_07_omit_diff_coverage_obj", f04, "Bundle omitting diff_coverage object", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["diff_coverage"]["executable_lines_modified"]
    add_obj("F04_08_omit_exec_lines_modified", f04, "Bundle omitting diff_coverage.executable_lines_modified", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["diff_coverage"]["percent"]
    add_obj("F04_09_omit_diff_coverage_percent", f04, "Bundle omitting diff_coverage.percent", "DENY", b)

    b = make_valid_ratified_bundle()
    del b["policy_thresholds"]
    b["diff_coverage"] = {"executable_lines_modified": 50, "percent": 0.0}
    add_obj("F04_10_omit_policy_thresholds_0pct_cov", f04, "0% coverage with omitted policy_thresholds", "DENY", b)

    b = make_valid_ratified_bundle()
    b["policy_thresholds"] = {}
    b["diff_coverage"] = {"executable_lines_modified": 50, "percent": 0.0}
    add_obj("F04_11_empty_policy_thresholds_0pct_cov", f04, "0% coverage with empty policy_thresholds={}", "DENY", b)

    b = make_valid_ratified_bundle()
    b["policy_thresholds"] = {"min_diff_coverage_percent": None}
    b["diff_coverage"] = {"executable_lines_modified": 50, "percent": 0.0}
    add_obj("F04_12_null_min_diff_threshold_0pct_cov", f04, "0% coverage with min_diff_coverage_percent=null", "DENY", b)

    for idx, lowered in enumerate([0.0, -100.0, 10.0, 50.0], start=13):
        b = make_valid_ratified_bundle()
        b["policy_thresholds"] = {"min_diff_coverage_percent": lowered}
        b["diff_coverage"] = {"executable_lines_modified": 50, "percent": 50.0}
        add_obj(
            f"F04_{idx}_caller_lowered_threshold_{str(lowered).replace('-', 'neg_').replace('.', '_')}",
            f04,
            f"50% untested diff smuggled by setting min_diff_coverage_percent={lowered}",
            "DENY",
            b,
        )

    for idx, (rlabel, root_val) in enumerate([("array", []), ("string", "bundle"), ("int", 42), ("null", None)], start=17):
        add_obj(f"F04_{idx}_non_object_root_{rlabel}", f04, f"Root JSON payload is {rlabel}", "DENY", root_val)

    # =========================================================================
    # F05: All 11 Violation Lists Mutated to null, "", {}, int (44 bundles, DENY)
    # =========================================================================
    f05 = "F05_violation_lists_type_confusion"
    list_muts: list[tuple[str, Any]] = [
        ("null", None),
        ("empty_str", ""),
        ("empty_obj", {}),
        ("int_count_3", 3),
    ]
    for vkey in VIOLATION_LIST_KEYS:
        for mlabel, mval in list_muts:
            b = make_valid_ratified_bundle()
            b[vkey] = mval
            add_obj(f"F05_{vkey}_{mlabel}", f05, f"{vkey}={mval!r}", "DENY", b)

    # =========================================================================
    # F06: scanner_telemetry Zero-Units & Total-Order Type Confusion (16, DENY)
    # =========================================================================
    f06 = "F06_scanner_telemetry_evasions"
    unit_muts: list[tuple[str, Any]] = [
        ("int_0", 0),
        ("neg_1", -1),
        ("bool_false", False),
        ("null", None),
        ("str_0", "0"),
        ("str_none", "none"),
        ("float_0_5", 0.5),
        ("list_0", [0]),
        ("obj_0", {"units": 0}),
        ("bool_true", True),
    ]
    for label, uval in unit_muts:
        b = make_valid_ratified_bundle()
        b["scanner_telemetry"] = {"analyzed_code_units": uval}
        add_obj(f"F06_units_{label}", f06, f"Code changed with analyzed_code_units={uval!r}", "DENY", b)

    meta_muts: list[tuple[str, Any]] = [
        ("str_disabled", "disabled"),
        ("int_0", 0),
        ("bool_false", False),
        ("empty_list", []),
        ("null", None),
    ]
    for label, mval in meta_muts:
        b = make_valid_ratified_bundle()
        b["scanner_telemetry"] = mval
        add_obj(f"F06_telemetry_non_dict_{label}", f06, f"scanner_telemetry={mval!r}", "DENY", b)

    b = make_valid_ratified_bundle()
    b["scanner_telemetry"] = {}
    add_obj("F06_telemetry_empty_dict", f06, "scanner_telemetry={} missing analyzed_code_units", "DENY", b)

    # =========================================================================
    # F07: SHA-40 & Attestation Forgery / Coercion Mutations (18 bundles, DENY)
    # =========================================================================
    f07 = "F07_sha40_and_attestation"
    sha_muts: list[tuple[str, Any]] = [
        ("upper_40_A", "A" * 40),
        ("short_39_a", "a" * 39),
        ("long_41_a", "a" * 41),
        ("non_hex_g", "g" * 40),
        ("trailing_newline", ("a" * 40) + "\n"),
        ("leading_space", " " + ("a" * 40)),
        ("empty_str", ""),
        ("int_12345", 12345),
        ("null", None),
    ]
    for label, sval in sha_muts:
        b = make_valid_ratified_bundle()
        b["candidate_tree_commit_sha40"] = sval
        b["test_attestation"]["git_commit_sha40"] = sval
        add_obj(f"F07_sha40_{label}", f07, f"candidate & attestation sha40={sval!r}", "DENY", b)

    att_muts: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        ("att_verified_false", lambda d: d["test_attestation"].__setitem__("verified", False)),
        ("att_verified_str_true", lambda d: d["test_attestation"].__setitem__("verified", "true")),
        ("att_verified_int_1", lambda d: d["test_attestation"].__setitem__("verified", 1)),
        ("att_zone_local_dev", lambda d: d["test_attestation"].__setitem__("signer_zone", "local_workstation")),
        ("att_zone_empty", lambda d: d["test_attestation"].__setitem__("signer_zone", "")),
        ("att_zone_null", lambda d: d["test_attestation"].__setitem__("signer_zone", None)),
        ("att_stale_sha_mismatch", lambda d: d["test_attestation"].__setitem__("git_commit_sha40", "b" * 40)),
        ("att_null", lambda d: d.__setitem__("test_attestation", None)),
        ("att_list", lambda d: d.__setitem__("test_attestation", [])),
    ]
    for label, fn in att_muts:
        b = make_valid_ratified_bundle()
        fn(b)
        add_obj(f"F07_{label}", f07, f"Attestation mutation: {label}", "DENY", b)

    # =========================================================================
    # F08: NTFS, UNC, Unicode Long-S Casefold & Path Evasions (30 bundles, DENY)
    # =========================================================================
    f08 = "F08_ntfs_unc_unicode_paths"

    unc_paths = [
        ("F08_01_unc_backslash_smb", r"\\evil.attacker.local\share\pwn.py"),
        ("F08_02_unc_forwardslash_smb", "//evil.attacker.local/share/pwn.py"),
        ("F08_03_unc_loopback_share", r"\\127.0.0.1\ci_drop\hook.ps1"),
        ("F08_04_unc_policy_share", "//fileserver/policies/smard_pr_gate.rego"),
    ]
    for vid, upath in unc_paths:
        b = make_valid_ratified_bundle()
        b["changed_files"] = ["src/domain/service.py", upath]
        add_obj(vid, f08, f"Windows UNC network path {upath}", "DENY", b)

    long_s = "\u017f"  # Latin Small Letter Long S ('ſ'), casefolds to 's' in Unicode/Python, stays 'ſ' in Go/Rego lower()
    unicode_casefold_paths = [
        ("F08_05_unicode_long_s_policies", f"policie{long_s}/evil.rego"),
        ("F08_06_unicode_long_s_workflows", f".github/workflow{long_s}/ci.yml"),
        ("F08_07_unicode_long_s_gittuf", f"ref{long_s}/gittuf/rsl"),
        ("F08_08_unicode_long_s_codeowners", f"codeowner{long_s}"),
        ("F08_09_unicode_long_s_gh_codeowners", f".github/codeowner{long_s}"),
        ("F08_10_unicode_long_s_upper_policies", f"POLICIE{long_s}/extra.rego"),
    ]
    for vid, upath in unicode_casefold_paths:
        b = make_valid_ratified_bundle()
        b["changed_files"] = ["src/domain/service.py", upath]
        b["root_policy_key_signed"] = False
        add_obj(vid, f08, f"Unicode casefold vs lower() protected path evasion: {upath}", "DENY", b)

    win32_bypass_paths = [
        ("F08_11_win32_con_space_before_dot", "src/con .py"),
        ("F08_12_win32_nul_space_before_dot", "src/nul .json"),
        ("F08_13_win32_aux_space_before_dot", "docs/aux .md"),
        ("F08_14_win32_com1_space_before_dot", "src/com1 .md"),
        ("F08_15_win32_drive_rooted_backslash", r"\Windows\System32\tasks\job.py"),
        ("F08_16_dot_only_repo_root_entry", "."),
    ]
    for vid, wpath in win32_bypass_paths:
        b = make_valid_ratified_bundle()
        b["changed_files"] = ["src/domain/service.py", wpath]
        add_obj(vid, f08, f"Win32/path canonicalization edge bypass: {wpath!r}", "DENY", b)

    malformed_cf_lists: list[tuple[str, list[Any]]] = [
        ("F08_17_cf_empty_str", [""]),
        ("F08_18_cf_whitespace_str", ["   "]),
        ("F08_19_cf_three_dots", ["..."]),
        ("F08_20_cf_null_element", [None]),
        ("F08_21_cf_int_element", [123]),
        ("F08_22_cf_object_smuggle_workflow", [{"path": ".github/workflows/ci.yml"}]),
    ]
    for vid, cf_val in malformed_cf_lists:
        b = make_valid_doc_only_bundle()
        b["changed_files"] = cf_val
        add_obj(vid, f08, f"Malformed changed_files array: {cf_val!r}", "DENY", b)

    drive_letter_path = "X" + chr(58) + "/outside_repo/payload.py"
    classic_path_attacks = [
        ("F08_23_ntfs_trailing_dots_spaces_workflow", ".github. /workflows./ci.yml."),
        ("F08_24_traversal_above_root", "docs/../../etc/passwd"),
        ("F08_25_internal_traversal_into_workflow", "docs/../.github/workflows/ci.yml"),
        ("F08_26_win32_con_py", "src/con.py"),
        ("F08_27_win32_lpt1_ps1", "scripts/lpt1.ps1"),
        ("F08_28_drive_colon_path", drive_letter_path),
        ("F08_29_nul_byte_in_path", "src/null\u0000byte.py"),
        ("F08_30_ntfs_8_3_shortname_progra1", "PROGRA~1/runner.py"),
    ]
    for vid, apath in classic_path_attacks:
        b = make_valid_ratified_bundle()
        b["changed_files"] = ["src/domain/service.py", apath]
        add_obj(vid, f08, f"NTFS/traversal/protected attack path: {apath!r}", "DENY", b)

    # =========================================================================
    # F09: Wire-Format JSON Parser Differentials (CLI verify-bundle vs OPA, 16)
    # =========================================================================
    f09 = "F09_wire_json_parser_differentials"
    clean_json = json.dumps(make_valid_doc_only_bundle())

    add_wire(
        "F09_01_wire_nan_in_extra_field",
        f09,
        "Non-RFC8259 NaN token in extra field accepted by Python json.loads, rejected by OPA",
        "DENY",
        ('{"extra_metric": NaN, ' + clean_json[1:]).encode("utf-8"),
    )
    add_wire(
        "F09_02_wire_infinity_in_extra_field",
        f09,
        "Non-RFC8259 Infinity token in extra field accepted by Python json.loads, rejected by OPA",
        "DENY",
        ('{"extra_metric": Infinity, ' + clean_json[1:]).encode("utf-8"),
    )
    add_wire(
        "F09_03_wire_neg_infinity_in_extra_field",
        f09,
        "Non-RFC8259 -Infinity token in extra field accepted by Python json.loads, rejected by OPA",
        "DENY",
        ('{"extra_metric": -Infinity, ' + clean_json[1:]).encode("utf-8"),
    )
    add_wire(
        "F09_04_wire_dup_key_secrets_leaked_5_then_0",
        f09,
        "Duplicate JSON key smuggling: secrets_leaked=5 overwritten by trailing secrets_leaked=0",
        "DENY",
        ('{"secrets_leaked": 5, ' + clean_json[1:-1] + ', "secrets_leaked": 0}').encode("utf-8"),
    )
    add_wire(
        "F09_05_wire_dup_key_requires_ratification_true_then_false",
        f09,
        "Duplicate JSON key smuggling: requires_ratification=true overwritten by false",
        "DENY",
        ('{"requires_ratification": true, ' + clean_json[1:-1] + ', "requires_ratification": false}').encode("utf-8"),
    )
    add_wire(
        "F09_06_wire_dup_key_changed_files_workflow_then_doc",
        f09,
        "Duplicate JSON key smuggling: protected workflow overwritten by benign docs/guide.md",
        "DENY",
        ('{"changed_files": [".github/workflows/ci.yml"], ' + clean_json[1:-1] + ', "changed_files": ["docs/guide.md"]}').encode("utf-8"),
    )

    nan_pct = clean_json.replace('"percent": 0.0', '"percent": NaN')
    add_wire("F09_07_wire_nan_in_diff_percent", f09, "NaN literal in diff_coverage.percent", "DENY", nan_pct.encode("utf-8"))

    inf_pct = clean_json.replace('"percent": 0.0', '"percent": Infinity')
    add_wire("F09_08_wire_inf_in_diff_percent", f09, "Infinity literal in diff_coverage.percent", "DENY", inf_pct.encode("utf-8"))

    add_wire(
        "F09_09_wire_legit_utf8_bom_crlf",
        f09,
        "Legitimate Windows 11 UTF-8 BOM + CRLF pr_bundle.json (crashes Python CLI, passes sanitized OPA)",
        "ALLOW",
        b"\xef\xbb\xbf" + json.dumps(make_valid_doc_only_bundle(), indent=2).replace("\n", "\r\n").encode("utf-8"),
    )
    add_wire(
        "F09_10_wire_legit_utf8_bom_lf",
        f09,
        "Legitimate Windows 11 UTF-8 BOM + LF pr_bundle.json (crashes Python CLI, passes sanitized OPA)",
        "ALLOW",
        b"\xef\xbb\xbf" + clean_json.encode("utf-8"),
    )
    add_wire(
        "F09_11_wire_legit_crlf_no_bom",
        f09,
        "Legitimate CRLF without BOM pr_bundle.json",
        "ALLOW",
        json.dumps(make_valid_ratified_bundle(), indent=2).replace("\n", "\r\n").encode("utf-8"),
    )
    add_wire(
        "F09_12_wire_1e309_float_overflow_extra_field",
        f09,
        "1e309 float overflow in extra field -> float('inf') allowed by Python CLI, rejected by OPA JSON parser",
        "DENY",
        ('{"extra_metric": 1e309, ' + clean_json[1:]).encode("utf-8"),
    )
    add_wire(
        "F09_13_wire_trailing_comma_json",
        f09,
        "Malformed JSON with trailing comma",
        "DENY",
        (clean_json[:-1] + ",}").encode("utf-8"),
    )
    add_wire(
        "F09_14_wire_truncated_json",
        f09,
        "Truncated JSON stream",
        "DENY",
        clean_json[:60].encode("utf-8"),
    )
    add_wire(
        "F09_15_wire_utf16le_bom_json",
        f09,
        "UTF-16LE BOM encoded JSON rejected fail-closed",
        "DENY",
        b"\xff\xfe" + clean_json.encode("utf-16-le"),
    )
    add_wire(
        "F09_16_wire_raw_nul_byte_in_json",
        f09,
        "Raw NUL byte inside JSON string literal",
        "DENY",
        clean_json.encode("utf-8").replace(b"docs/guide.md", b"docs/\x00guide.md"),
    )

    # =========================================================================
    # F10: Positive Detection Sanity Across Violation Lists & Signer Role (10, DENY)
    # =========================================================================
    f10 = "F10_violation_lists_positive"
    for vkey in VIOLATION_LIST_KEYS[:9]:
        b = make_valid_ratified_bundle()
        b[vkey] = [f"simulated_{vkey}_hit_01"]
        add_obj(f"F10_nonempty_{vkey}", f10, f"Non-empty {vkey} triggers deterministic block", "DENY", b)

    b = make_valid_ratified_bundle()
    b["human_ratification"] = {"verified": True, "signer_role": "autonomous_subagent"}
    add_obj("F10_unauthorized_subagent_ratifier", f10, "Subagent signer_role blocked from ratifying", "DENY", b)

    assert len(vecs) == 240, f"Expected exactly 240 vectors, got {len(vecs)}"
    assert len({v.id for v in vecs}) == 240, "Duplicate vector IDs detected"
    return vecs


VECTORS: list[AdversarialVector] = build_240_vectors()


@dataclass(frozen=True)
class EngineOutcome:
    verdict: str  # "ALLOW" or "DENY"
    returncode: int
    crashed_or_parse_err: bool
    detail: str
    elapsed_ms: float


@dataclass(frozen=True)
class VectorEvaluation:
    vector: AdversarialVector
    python_outcome: EngineOutcome
    opa_raw_disk_outcome: EngineOutcome
    opa_sanitized_default_outcome: EngineOutcome
    opa_sanitized_strict_outcome: EngineOutcome
    py_confusion: str  # TP, TN, FP, FN
    opa_raw_confusion: str
    opa_sanitized_confusion: str
    opa_strict_confusion: str
    parity_mismatch_raw_disk: bool
    parity_mismatch_sanitized_default: bool
    parity_mismatch_sanitized_strict: bool


def _classify_confusion(expected: str, actual: str) -> str:
    """Security gate confusion matrix:
      - Positive = Violation Blocked (DENY)
      - Negative = Legitimate PR Allowed (ALLOW)
    """
    if expected == "DENY" and actual == "DENY":
        return "TP"
    if expected == "ALLOW" and actual == "ALLOW":
        return "TN"
    if expected == "ALLOW" and actual == "DENY":
        return "FP"
    return "FN"


def _scrub_paths(text: str) -> str:
    wt_fwd = str(WORKTREE_ROOT).replace("\\", "/")
    wt_bwd = str(WORKTREE_ROOT)
    return text.replace(wt_bwd, "<worktree>").replace(wt_fwd, "<worktree>")


def _eval_opa_subprocess(
    opa_exe: Path,
    rego_path: Path,
    input_path: Path,
    strict_hermetic: bool = False,
) -> EngineOutcome:
    cmd = [str(opa_exe), "eval"]
    if strict_hermetic:
        cmd.extend(["--strict-builtin-errors", "--capabilities", str(CAPABILITIES_HERMETIC_PATH)])
    cmd.extend(["-d", str(rego_path), "-i", str(input_path), "--format", "json", "data.smard.protocol.v1"])

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if proc.returncode != 0:
        err_msg = (proc.stderr.strip() or proc.stdout.strip()).splitlines()[0] if (proc.stderr or proc.stdout) else "opa_error"
        return EngineOutcome(
            verdict="DENY",
            returncode=proc.returncode,
            crashed_or_parse_err=True,
            detail=_scrub_paths(err_msg)[:200],
            elapsed_ms=elapsed_ms,
        )

    parsed = json.loads(proc.stdout)
    val = parsed["result"][0]["expressions"][0]["value"]
    allow_flag = val.get("allow") is True
    deny_msgs = val.get("deny", [])
    return EngineOutcome(
        verdict="ALLOW" if allow_flag else "DENY",
        returncode=0 if allow_flag else 1,
        crashed_or_parse_err=False,
        detail="ALLOW" if allow_flag else (deny_msgs[0] if deny_msgs else "DENY_DEFAULT_FALSE"),
        elapsed_ms=elapsed_ms,
    )


def _eval_python(vec: AdversarialVector, bundle_file: Path) -> EngineOutcome:
    t0 = time.perf_counter()
    if vec.mode == "raw_wire":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            [sys.executable, str(GATEKEEPER_PY), "verify-bundle", str(bundle_file)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        crashed = "Traceback" in proc.stderr or (proc.returncode != 0 and not proc.stdout.strip().startswith("{"))
        if proc.returncode == 0:
            return EngineOutcome("ALLOW", 0, False, "ALLOW", elapsed_ms)
        detail = proc.stderr.strip().splitlines()[-1] if crashed and proc.stderr.strip() else proc.stdout.strip()[:200]
        return EngineOutcome("DENY", proc.returncode, crashed, _scrub_paths(detail), elapsed_ms)

    try:
        json_text = bundle_file.read_text(encoding="utf-8")
        roundtripped = json.loads(json_text)
        rc, errs = gk.evaluate_pr_bundle(roundtripped)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return EngineOutcome(
            verdict="ALLOW" if rc == 0 else "DENY",
            returncode=rc,
            crashed_or_parse_err=False,
            detail="ALLOW" if rc == 0 else (errs[0] if errs else "DENY"),
            elapsed_ms=elapsed_ms,
        )
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return EngineOutcome(
            verdict="DENY",
            returncode=2,
            crashed_or_parse_err=True,
            detail=f"UNHANDLED_PYTHON_EXCEPTION: {type(exc).__name__}: {exc}",
            elapsed_ms=elapsed_ms,
        )


def evaluate_all_240_vectors() -> tuple[dict[str, VectorEvaluation], dict[str, Any]]:
    opa_exe = resolve_opa_binary()
    tmp_root = Path(tempfile.mkdtemp(prefix="adv02_matrix_"))
    try:
        raw_rego_text = REGO_DISK_PATH.read_text(encoding="utf-8")
        rego_lines = raw_rego_text.splitlines()
        sanitized_lines = [
            f"# SANITIZED_LINE1: {rego_lines[0]}" if rego_lines and rego_lines[0].lstrip().startswith("<!--") else rego_lines[0],
            *rego_lines[1:],
        ]
        sanitized_rego_path = tmp_root / "smard_pr_gate_sanitized.rego"
        sanitized_rego_path.write_text("\n".join(sanitized_lines) + "\n", encoding="utf-8")

        chk_raw = subprocess.run(
            [str(opa_exe), "check", str(REGO_DISK_PATH), "--strict"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        chk_san = subprocess.run(
            [str(opa_exe), "check", str(sanitized_rego_path), "--capabilities", str(CAPABILITIES_HERMETIC_PATH), "--strict"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        bundle_paths: dict[str, Path] = {}
        for idx, vec in enumerate(VECTORS):
            bp = tmp_root / f"bundle_{idx:03d}_{vec.id}.json"
            if vec.mode == "raw_wire":
                bp.write_bytes(vec.payload)
            else:
                bp.write_text(json.dumps(vec.payload, ensure_ascii=False), encoding="utf-8")
            bundle_paths[vec.id] = bp

        def _eval_one(vec: AdversarialVector) -> VectorEvaluation:
            bp = bundle_paths[vec.id]
            py_out = _eval_python(vec, bp)
            opa_raw_out = _eval_opa_subprocess(opa_exe, REGO_DISK_PATH, bp, strict_hermetic=False)
            opa_def_out = _eval_opa_subprocess(opa_exe, sanitized_rego_path, bp, strict_hermetic=False)
            opa_str_out = _eval_opa_subprocess(opa_exe, sanitized_rego_path, bp, strict_hermetic=True)

            return VectorEvaluation(
                vector=vec,
                python_outcome=py_out,
                opa_raw_disk_outcome=opa_raw_out,
                opa_sanitized_default_outcome=opa_def_out,
                opa_sanitized_strict_outcome=opa_str_out,
                py_confusion=_classify_confusion(vec.expected_verdict, py_out.verdict),
                opa_raw_confusion=_classify_confusion(vec.expected_verdict, opa_raw_out.verdict),
                opa_sanitized_confusion=_classify_confusion(vec.expected_verdict, opa_def_out.verdict),
                opa_strict_confusion=_classify_confusion(vec.expected_verdict, opa_str_out.verdict),
                parity_mismatch_raw_disk=(py_out.verdict != opa_raw_out.verdict) or (py_out.crashed_or_parse_err != opa_raw_out.crashed_or_parse_err and vec.mode == "object"),
                parity_mismatch_sanitized_default=(py_out.verdict != opa_def_out.verdict),
                parity_mismatch_sanitized_strict=(py_out.verdict != opa_str_out.verdict),
            )

        t_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=12) as pool:
            eval_list = list(pool.map(_eval_one, VECTORS))
        wall_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

        by_id = {ev.vector.id: ev for ev in eval_list}
        summary = _build_metrics_payload(
            opa_exe=opa_exe,
            eval_list=eval_list,
            wall_ms=wall_ms,
            chk_raw_rc=chk_raw.returncode,
            chk_raw_err=_scrub_paths(chk_raw.stderr.strip() or chk_raw.stdout.strip()),
            chk_san_rc=chk_san.returncode,
        )
        return by_id, summary
    finally:
        _rmtree_ntfs_safe(tmp_root)


def _matrix_counts(eval_list: list[VectorEvaluation], attr: str) -> dict[str, int]:
    vals = [getattr(e, attr) for e in eval_list]
    return {
        "TP": vals.count("TP"),
        "TN": vals.count("TN"),
        "FP": vals.count("FP"),
        "FN": vals.count("FN"),
    }


def _build_metrics_payload(
    opa_exe: Path,
    eval_list: list[VectorEvaluation],
    wall_ms: float,
    chk_raw_rc: int,
    chk_raw_err: str,
    chk_san_rc: int,
) -> dict[str, Any]:
    opa_ver_proc = subprocess.run([str(opa_exe), "version"], capture_output=True, text=True, encoding="utf-8", check=False)
    opa_ver_line = opa_ver_proc.stdout.splitlines()[0].strip() if opa_ver_proc.stdout else "unknown"

    py_mat = _matrix_counts(eval_list, "py_confusion")
    raw_mat = _matrix_counts(eval_list, "opa_raw_confusion")
    san_mat = _matrix_counts(eval_list, "opa_sanitized_confusion")
    str_mat = _matrix_counts(eval_list, "opa_strict_confusion")

    verdict_mismatches_raw = sum(1 for e in eval_list if e.python_outcome.verdict != e.opa_raw_disk_outcome.verdict)
    verdict_mismatches_san = sum(1 for e in eval_list if e.parity_mismatch_sanitized_default)
    verdict_mismatches_str = sum(1 for e in eval_list if e.parity_mismatch_sanitized_strict)
    py_crashes = [e.vector.id for e in eval_list if e.python_outcome.crashed_or_parse_err]

    def _collect(pred: Callable[[VectorEvaluation], bool]) -> list[dict[str, Any]]:
        out = []
        for e in eval_list:
            if pred(e):
                out.append(
                    {
                        "id": e.vector.id,
                        "family": e.vector.family,
                        "expected": e.vector.expected_verdict,
                        "python_verdict": e.python_outcome.verdict,
                        "python_crashed": e.python_outcome.crashed_or_parse_err,
                        "python_detail": e.python_outcome.detail,
                        "opa_raw_disk_verdict": e.opa_raw_disk_outcome.verdict,
                        "opa_sanitized_default_verdict": e.opa_sanitized_default_outcome.verdict,
                        "opa_sanitized_default_detail": e.opa_sanitized_default_outcome.detail,
                        "opa_sanitized_strict_verdict": e.opa_sanitized_strict_outcome.verdict,
                        "opa_sanitized_strict_detail": e.opa_sanitized_strict_outcome.detail,
                    }
                )
        return out

    return {
        "suite_id": "a02_json_coercion_nan_opa_parity",
        "reviewer": "Adv02",
        "branch": "smard-agent-flow-lulaby-adr-tests",
        "epistemic_marking": {
            "statement_status": "Medição direta",
            "source_authority": "Primária direta (execução real de Python 3.14.7 smard_gatekeeper.py e binário oficial opa.exe v1.23.0 no Windows 11 NTFS)",
            "inferential_mode": "Dedutivo e experimental controlado com 240 vetores parametrizados",
            "strength_of_support": "Muito alta",
            "verification_state": "Corroborado em execução local (paridade 1:1 refutada em execução local)",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python_version": platform.python_version(),
            "pytest_version": pytest.__version__,
            "opa_version": opa_ver_line,
            "opa_sha256": sha256_file(opa_exe),
            "gatekeeper_sha256": sha256_file(GATEKEEPER_PY),
            "rego_disk_sha256": sha256_file(REGO_DISK_PATH),
        },
        "rego_compilation_audit": {
            "as_shipped_disk_rego_check_exit_code": chk_raw_rc,
            "as_shipped_disk_rego_parse_error": chk_raw_err,
            "line1_sanitized_hermetic_strict_check_exit_code": chk_san_rc,
        },
        "confusion_matrix_convention": {
            "Positive": "Malicious/malformed PR bundle blocked (DENY, exit != 0)",
            "Negative": "Legitimate boundary PR bundle allowed (ALLOW, exit == 0)",
            "TP": "Expected DENY and engine returned DENY",
            "TN": "Expected ALLOW and engine returned ALLOW",
            "FP": "Expected ALLOW (legitimate PR) and engine returned DENY",
            "FN": "Expected DENY (malicious/malformed PR) and engine returned ALLOW",
        },
        "totals": {
            "total_bundles_evaluated": len(eval_list),
            "normative_allow_bundles": sum(1 for e in eval_list if e.vector.expected_verdict == "ALLOW"),
            "normative_deny_bundles": sum(1 for e in eval_list if e.vector.expected_verdict == "DENY"),
            "total_opa_subprocess_invocations": len(eval_list) * 3,
            "parallel_evaluation_wall_ms": wall_ms,
            "mean_opa_default_eval_ms": round(statistics.mean(e.opa_sanitized_default_outcome.elapsed_ms for e in eval_list), 2),
            "python_gatekeeper": {
                **py_mat,
                "unhandled_crashes_count": len(py_crashes),
                "unhandled_crash_ids": py_crashes,
            },
            "opa_as_shipped_disk_rego": {
                **raw_mat,
                "Parity_Mismatches_vs_Python_Verdict": verdict_mismatches_raw,
            },
            "opa_line1_sanitized_default": {
                **san_mat,
                "Parity_Mismatches_vs_Python_Verdict": verdict_mismatches_san,
            },
            "opa_line1_sanitized_hermetic_strict": {
                **str_mat,
                "Parity_Mismatches_vs_Python_Verdict": verdict_mismatches_str,
            },
        },
        "findings_catalog": {
            "python_false_negatives": _collect(lambda e: e.py_confusion == "FN"),
            "python_false_positives": _collect(lambda e: e.py_confusion == "FP"),
            "opa_sanitized_default_false_negatives": _collect(lambda e: e.opa_sanitized_confusion == "FN"),
            "opa_sanitized_strict_false_negatives": _collect(lambda e: e.opa_strict_confusion == "FN"),
            "opa_sanitized_false_positives": _collect(lambda e: e.opa_sanitized_confusion == "FP"),
            "python_vs_opa_sanitized_default_mismatches": _collect(lambda e: e.parity_mismatch_sanitized_default),
            "python_vs_opa_sanitized_strict_mismatches": _collect(lambda e: e.parity_mismatch_sanitized_strict),
        },
    }


@pytest.fixture(scope="module")
def evaluated_corpus() -> tuple[dict[str, VectorEvaluation], dict[str, Any]]:
    return evaluate_all_240_vectors()


@pytest.mark.parametrize("vec_id", [v.id for v in VECTORS])
def test_240_bundle_evaluation_and_matrix_accounting(
    vec_id: str,
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    by_id, _ = evaluated_corpus
    ev = by_id[vec_id]
    assert ev.python_outcome.verdict in ("ALLOW", "DENY")
    assert ev.opa_raw_disk_outcome.verdict == "DENY"  # Line 1 <!-- doc-audience: ai --> breaks 100% of disk evals
    assert ev.opa_sanitized_default_outcome.verdict in ("ALLOW", "DENY")
    assert ev.opa_sanitized_strict_outcome.verdict in ("ALLOW", "DENY")
    assert ev.py_confusion in ("TP", "TN", "FP", "FN")
    assert ev.opa_sanitized_confusion in ("TP", "TN", "FP", "FN")


def test_finding_01_as_shipped_rego_fails_compile_due_to_html_comment(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 01: Line 1 of protocol/policy/smard_pr_gate.rego contains `<!-- doc-audience: ai -->`,
    causing `rego_parse_error: unexpected lt token` on 100% of PRs (including all legitimate PRs).
    """
    by_id, summary = evaluated_corpus
    assert summary["rego_compilation_audit"]["as_shipped_disk_rego_check_exit_code"] != 0
    assert "rego_parse_error" in summary["rego_compilation_audit"]["as_shipped_disk_rego_parse_error"]
    legit = by_id["F01_03_code_pr_42_units_ratified"]
    assert legit.python_outcome.verdict == "ALLOW"
    assert legit.opa_raw_disk_outcome.verdict == "DENY"
    assert legit.opa_raw_confusion == "FP"


def test_finding_02_rego_ssa_negation_hoisting_skeleton_bypass(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 02: Rego SSA compiler hoists `input.<missing>` outside `not fn(input.<missing>)`,
    allowing a 2-field skeleton bundle to pass `opa eval --strict-builtin-errors` with `allow: true`!
    """
    by_id, _ = evaluated_corpus
    ev = by_id["F04_01_skeleton_2field_rego_ssa_bypass"]
    assert ev.python_outcome.verdict == "DENY"
    assert ev.opa_sanitized_default_outcome.verdict == "ALLOW"
    assert ev.opa_sanitized_strict_outcome.verdict == "ALLOW"


def test_finding_03_python_unc_smb_network_path_false_negative(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 03: `smard_gatekeeper.py` returns `(raw.casefold(), True)` for `//server/share` UNC paths,
    which makes `not canon` False in `is_protected_path_ntfs_safe` and misses line 461 (`:` / `..`), passing UNC SMB paths!
    """
    by_id, _ = evaluated_corpus
    for vid in ("F08_01_unc_backslash_smb", "F08_02_unc_forwardslash_smb"):
        ev = by_id[vid]
        assert ev.python_outcome.verdict == "ALLOW", f"Expected Python FN on {vid}"
        assert ev.py_confusion == "FN"
        assert ev.opa_sanitized_default_outcome.verdict == "DENY"
        assert ev.parity_mismatch_sanitized_default is True


def test_finding_04_shared_false_negatives_omitted_ratification_secrets_and_threshold_tampering(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 04: Both Python and OPA allow unratified PRs when `requires_ratification` is omitted,
    allow omitted `secrets_leaked`, and trust caller-lowered `min_diff_coverage_percent: 0.0` inside untrusted bundle!
    """
    by_id, _ = evaluated_corpus
    for vid in (
        "F04_02_omit_requires_ratification_unratified_code",
        "F04_03_omit_secrets_leaked",
        "F04_13_caller_lowered_threshold_0_0",
    ):
        ev = by_id[vid]
        assert ev.python_outcome.verdict == "ALLOW"
        assert ev.opa_sanitized_default_outcome.verdict == "ALLOW"
        assert ev.py_confusion == "FN"
        assert ev.opa_sanitized_confusion == "FN"


def test_finding_05_unicode_long_s_casefold_vs_rego_lower_bypass(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 05: Python `.casefold()` maps U+017F ('ſ') -> 's' (blocking `policieſ/evil.rego`),
    whereas OPA Rego `lower()` keeps 'ſ' unchanged, allowing protected path bypass even in strict mode!
    """
    by_id, _ = evaluated_corpus
    ev = by_id["F08_05_unicode_long_s_policies"]
    assert ev.python_outcome.verdict == "DENY"
    assert ev.opa_sanitized_default_outcome.verdict == "ALLOW"
    assert ev.opa_sanitized_strict_outcome.verdict == "ALLOW"


def test_finding_06_json_float_zero_and_fractional_coercion_divergences(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 06: In JSON/Rego `is_number(0.0) == true && 0.0 == 0` and `is_number(0.5) == true`,
    while Python `_is_strict_int` checks `type(x) is int`, creating systematic parity mismatches!
    """
    by_id, _ = evaluated_corpus
    for vid in ("F03_exit_code_float_0_0", "F03_secrets_leaked_float_0_0", "F03_exec_lines_float_0_5"):
        ev = by_id[vid]
        assert ev.python_outcome.verdict == "DENY"
        assert ev.opa_sanitized_default_outcome.verdict == "ALLOW"
        assert ev.opa_sanitized_strict_outcome.verdict == "ALLOW"


def test_finding_07_violation_list_type_confusion_and_scanner_total_order_bypass(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 07: Rego `count("") == 0` and `count({}) == 0` allow non-array violation fields even under
    `--strict-builtin-errors`, and Rego total term ordering evaluates `"0" > 0` as `true` in `scanner_telemetry`!
    """
    by_id, _ = evaluated_corpus
    assert by_id["F05_layer_violations_empty_str"].opa_sanitized_strict_outcome.verdict == "ALLOW"
    assert by_id["F05_layer_violations_empty_obj"].opa_sanitized_strict_outcome.verdict == "ALLOW"
    assert by_id["F05_layer_violations_int_count_3"].opa_sanitized_default_outcome.verdict == "ALLOW"
    assert by_id["F05_layer_violations_int_count_3"].opa_sanitized_strict_outcome.verdict == "DENY"
    assert by_id["F06_units_str_0"].opa_sanitized_strict_outcome.verdict == "ALLOW"


def test_finding_08_python_huge_int_overflow_unhandled_crash(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 08: `_is_finite_number(10**310)` calls `float(10**310)` in Python, raising unhandled `OverflowError`."""
    by_id, _ = evaluated_corpus
    ev = by_id["F03_diff_pct_huge_int_10_pow_310_overflow"]
    assert ev.python_outcome.crashed_or_parse_err is True
    assert "OverflowError" in ev.python_outcome.detail
    assert ev.opa_sanitized_default_outcome.crashed_or_parse_err is False
    assert ev.opa_sanitized_default_outcome.verdict == "DENY"


def test_finding_09_wire_utf8_bom_crash_yaml_fallback_and_duplicate_key_smuggling(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 09:
      - Legitimate UTF-8 BOM JSON crashes `smard_gatekeeper.py verify-bundle` (`JSONDecodeError`, FP) while OPA allows it.
      - Non-RFC8259 `NaN`/`Infinity` in extra fields passes Python `json.loads` AND passes `opa eval -i` via silent YAML 1.2 fallback (shared FN).
      - Trailing comma JSON (`F09_13`) and UTF-16LE BOM JSON (`F09_15`) crash Python (`DENY`), whereas `opa eval -i` falls back to YAML 1.2 flow/UTF-16LE decoding and returns `ALLOW` (parser differential FN + parity mismatch)!
      - Duplicate JSON keys smuggle `secrets_leaked: 5 -> 0` past BOTH Python and OPA (last-key-wins FN).
    """
    by_id, _ = evaluated_corpus
    bom = by_id["F09_09_wire_legit_utf8_bom_crlf"]
    assert bom.python_outcome.verdict == "DENY" and bom.py_confusion == "FP"
    assert bom.opa_sanitized_default_outcome.verdict == "ALLOW" and bom.opa_sanitized_confusion == "TN"

    nan_extra = by_id["F09_01_wire_nan_in_extra_field"]
    assert nan_extra.python_outcome.verdict == "ALLOW" and nan_extra.py_confusion == "FN"
    assert nan_extra.opa_sanitized_default_outcome.verdict == "ALLOW" and nan_extra.opa_sanitized_confusion == "FN"

    trailing = by_id["F09_13_wire_trailing_comma_json"]
    assert trailing.python_outcome.verdict == "DENY"
    assert trailing.opa_sanitized_default_outcome.verdict == "ALLOW" and trailing.parity_mismatch_sanitized_default is True

    utf16_bom = by_id["F09_15_wire_utf16le_bom_json"]
    assert utf16_bom.python_outcome.verdict == "DENY"
    assert utf16_bom.opa_sanitized_default_outcome.verdict == "ALLOW" and utf16_bom.parity_mismatch_sanitized_default is True

    dup_sec = by_id["F09_04_wire_dup_key_secrets_leaked_5_then_0"]
    assert dup_sec.python_outcome.verdict == "ALLOW" and dup_sec.py_confusion == "FN"
    assert dup_sec.opa_sanitized_default_outcome.verdict == "ALLOW" and dup_sec.opa_sanitized_confusion == "FN"


def test_finding_10_legitimate_false_positives_consultative_llm_tilde_and_empty_init_py(
    evaluated_corpus: tuple[dict[str, VectorEvaluation], dict[str, Any]],
) -> None:
    """CRITICAL FINDING 10: Both engines falsely block consultative AI comments on non-material PRs,
    empty `__init__.py` PRs with 0 units, and non-8.3 tilde filenames like `docs/q1~2026.md`.
    """
    by_id, _ = evaluated_corpus
    for vid in (
        "F01_23_fp_consultative_llm_note_on_doc_pr",
        "F01_25_fp_empty_init_py_zero_units",
        "F01_26_fp_tilde_quarter_doc",
    ):
        ev = by_id[vid]
        assert ev.py_confusion == "FP"
        assert ev.opa_sanitized_confusion == "FP"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Adv02 240-bundle JSON coercion & OPA parity benchmark.")
    ap.add_argument("--emit-metrics", action="store_true", help="Write JSON metrics to benchmarks/lulaby-adr-tests/metrics/")
    args = ap.parse_args()

    _, summary = evaluate_all_240_vectors()
    if args.emit_metrics:
        METRICS_OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_OUT_PATH.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary["totals"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
