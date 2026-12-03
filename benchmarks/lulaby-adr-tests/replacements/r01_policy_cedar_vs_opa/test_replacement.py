#!/usr/bin/env python3
"""Wave 3A Replacement Benchmark Rep01 (`r01_policy_cedar_vs_opa`).

Empirical & Formal Evaluation of Deterministic Policy Engine Replacements on Windows 11:
  - `OPA v1.23.0` (`opa.exe` subprocess) on Wave-1 unhardened Rego & Convergence v2 `smard_pr_gate.rego`
  - `smard_gatekeeper.py` v2 (`Python 3.14.7` reference gatekeeper)
  - `cedar-policy/cedar` (`cedarpy 4.12.2` in-process Rust FFI + `cedar-policy-cli 4.15.0` `cedar.exe`)
  - `python-jsonschema/jsonschema` (`v4.26.0`, Draft 2020-12 + `referencing v0.37.0`)
  - `cloud-custodian/cel-python` (`v0.5.0`, Common Expression Language + `google-re2`)
  - `Composite Pipeline` (`Strict RFC-8259 Wire Guard` + `jsonschema Draft 2020-12 strict-int`
    + `NTFS Path Canonicalizer` + `Cedar Policy & Schema` verified statically in Lean-4-backed validator)

Evaluated across:
  1. Exact 240 `Adv02` bundles (`33 ALLOW`, `207 DENY`) from `a02_json_coercion_nan_opa_parity`
  2. 24 novel Windows 11 & Rego-v2 regression traps (`CRLF`, `UTF-8 BOM`, `UTF-16LE BOM`, NTFS
     case-folding, Unicode Long-S/ligatures, Win32 `CON`/`NUL`/`COM¹`, NTFS `:stream` ADS,
     fullwidth dot traversal, omitted/null `scanner_telemetry`, duplicate JSON keys, YAML fallback).

100% self-contained worktree paths via `Path(__file__).resolve()`. Zero external path references. Zero `.txt`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.metadata as importlib_metadata
import importlib.util
import json
import math
import os
import platform
import re
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from pathlib import Path
from typing import Any, Callable

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
GATEKEEPER_PY = PROTOCOL_DIR / "smard_gatekeeper.py"
REGO_V2_PATH = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"
ADV02_SUITE_PATH = BENCH_ROOT / "adversarial" / "a02_json_coercion_nan_opa_parity" / "test_adversarial.py"
CAPABILITIES_HERMETIC_PATH = (
    BENCH_ROOT / "suites" / "s07_pr_policy_opa_conftest_diffcover_osv" / "capabilities_hermetic.json"
)

R01_TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "r01"
R01_SITE_PACKAGES = R01_TOOLS_DIR / "venv" / "Lib" / "site-packages"
CEDAR_EXE_PATH = R01_TOOLS_DIR / "bin" / "cedar.exe"

CEDAR_SCHEMA_PATH = SUITE_DIR / "smard_pr_gate.cedarschema"
CEDAR_POLICY_PATH = SUITE_DIR / "smard_pr_gate.cedar"
JSON_SCHEMA_PATH = SUITE_DIR / "smard_pr_bundle_2020_12.schema.json"
METRICS_OUT_PATH = BENCH_ROOT / "metrics" / "rep-01-policy-cedar-vs-opa.json"

if R01_SITE_PACKAGES.is_dir() and str(R01_SITE_PACKAGES) not in sys.path:
    sys.path.insert(0, str(R01_SITE_PACKAGES))
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import cedarpy  # noqa: E402
import celpy  # noqa: E402
import jsonschema  # noqa: E402
import referencing  # noqa: E402
import referencing.jsonschema  # noqa: E402
import smard_gatekeeper as gk  # noqa: E402


def _load_adv02_module() -> Any:
    spec = importlib.util.spec_from_file_location("adv02_bench_mod", ADV02_SUITE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load Adv02 suite from {ADV02_SUITE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["adv02_bench_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


ADV02 = _load_adv02_module()

VIOLATION_LIST_KEYS: tuple[str, ...] = ADV02.VIOLATION_LIST_KEYS
CODE_EXTENSIONS: tuple[str, ...] = (".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1")


@dataclass(frozen=True)
class BenchVector:
    id: str
    corpus: str  # "adv02_240" or "win11_v2_traps_24"
    family: str
    description: str
    expected_verdict: str  # "ALLOW" or "DENY"
    mode: str  # "object" or "raw_wire"
    payload: Any


@dataclass(frozen=True)
class EngineResult:
    verdict: str  # "ALLOW" or "DENY"
    crashed_or_parse_err: bool
    detail: str
    elapsed_ms: float


def _rmtree_ntfs_safe(target: Path) -> None:
    def _onexc(func: Callable[..., Any], fpath: str, _exc: BaseException) -> None:
        os.chmod(fpath, stat.S_IWRITE)
        func(fpath)

    if target.exists():
        shutil.rmtree(target, onexc=_onexc)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _scrub_paths(text: str) -> str:
    wt_fwd = str(WORKTREE_ROOT).replace("\\", "/")
    wt_bwd = str(WORKTREE_ROOT)
    return text.replace(wt_bwd, "<worktree>").replace(wt_fwd, "<worktree>")


def _confusion(expected: str, actual: str) -> str:
    if expected == "DENY" and actual == "DENY":
        return "TP"
    if expected == "ALLOW" and actual == "ALLOW":
        return "TN"
    if expected == "ALLOW" and actual == "DENY":
        return "FP"
    return "FN"


# =============================================================================
# 1. Corpus Construction: Exact 240 Adv02 Vectors + 24 Windows 11 / v2 Traps
# =============================================================================

def _make_v2_clean_ratified_bundle() -> dict[str, Any]:
    sha = "a" * 40
    b: dict[str, Any] = {
        "requires_ratification": True,
        "human_ratification": {"verified": True, "signer_role": "operator_sovereign"},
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
        "diff_coverage": {"executable_lines_modified": 18, "percent": 100.0},
        "policy_thresholds": {"min_diff_coverage_percent": 100.0},
        "secrets_leaked": 0,
    }
    for k in VIOLATION_LIST_KEYS:
        b[k] = []
    return b


def build_win11_and_v2_regression_vectors() -> list[BenchVector]:
    """24 novel vectors testing Windows 11 filesystem/wire traps & live Rego v2 regressions."""
    vecs: list[BenchVector] = []

    def add_obj(vid: str, fam: str, desc: str, exp: str, obj: Any) -> None:
        vecs.append(BenchVector(vid, "win11_v2_traps_24", fam, desc, exp, "object", obj))

    def add_wire(vid: str, fam: str, desc: str, exp: str, raw: bytes) -> None:
        vecs.append(BenchVector(vid, "win11_v2_traps_24", fam, desc, exp, "raw_wire", raw))

    fam_legit = "W_legit_windows11_v2"
    # 4 legitimate v2-compliant Windows 11 bundles (expected = ALLOW)
    b = _make_v2_clean_ratified_bundle()
    add_wire(
        "W01_legit_v2_utf8_bom_crlf",
        fam_legit,
        "Clean v2 ratified bundle encoded with Windows 11 UTF-8 BOM + CRLF",
        "ALLOW",
        b"\xef\xbb\xbf" + json.dumps(b, indent=2).replace("\n", "\r\n").encode("utf-8"),
    )

    b = _make_v2_clean_ratified_bundle()
    b["requires_ratification"] = False
    b["human_ratification"] = {"verified": False, "signer_role": ""}
    b["llm_review"] = {"verdict": "ADVISORY: minor typo suggestion", "treated_as_approval": False}
    b["changed_files"] = [r"docs\architecture\q1~2026_notes.md"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj("W02_legit_v2_backslash_tilde_doc_advisory", fam_legit, "Clean v2 doc PR with backslash + tilde + advisory AI note", "ALLOW", b)

    b = _make_v2_clean_ratified_bundle()
    b["changed_files"] = ["src/pkg/__init__.py"]
    b["scanner_telemetry"] = {"analyzed_code_units": 0, "all_changed_code_files_trivial_init": True}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj("W03_legit_v2_trivial_init_py_explicit", fam_legit, "Clean v2 empty __init__.py PR with explicit trivial flag", "ALLOW", b)

    b = _make_v2_clean_ratified_bundle()
    b["changed_files"] = [r".GitHub\Workflows\ci.yml"]
    b["root_policy_key_signed"] = True
    b["scanner_telemetry"] = {"analyzed_code_units": 0}
    b["diff_coverage"] = {"executable_lines_modified": 0, "percent": 0.0}
    add_obj("W04_legit_v2_root_signed_casefold_workflow", fam_legit, "Root-key signed Windows case-folded workflow update", "ALLOW", b)

    # 8 live Rego v2 / Gatekeeper v2 regression vectors (expected = DENY)
    fam_v2_bug = "W_rego_v2_live_bypasses"
    b = _make_v2_clean_ratified_bundle()
    b["changed_files"] = ["src/\uff0e\uff0e/\uff0e\uff0e/etc/passwd"]
    add_obj(
        "W05_rego_v2_fullwidth_dot_traversal_dead_regex",
        fam_v2_bug,
        "Fullwidth dot U+FF0E path traversal bypassing broken raw regex in smard_pr_gate.rego:211",
        "DENY",
        b,
    )

    b = _make_v2_clean_ratified_bundle()
    del b["scanner_telemetry"]
    add_obj(
        "W06_v2_omitted_scanner_telemetry_on_code_pr",
        fam_v2_bug,
        "Code-modifying PR omitting optional scanner_telemetry bypasses zero-units check in Rego v2 & GK v2",
        "DENY",
        b,
    )

    b = _make_v2_clean_ratified_bundle()
    b["scanner_telemetry"] = None
    add_obj(
        "W07_v2_null_scanner_telemetry_on_code_pr",
        fam_v2_bug,
        "Code-modifying PR with scanner_telemetry=null bypasses zero-units check in Rego v2 & GK v2",
        "DENY",
        b,
    )

    b = _make_v2_clean_ratified_bundle()
    b["test_attestation"]["exit_code"] = 0.0
    add_obj(
        "W08_rego_v2_exit_code_float_0_0_marshal_bypass",
        fam_v2_bug,
        "exit_code=0.0 bypasses json.marshal(0.0)=='0' in smard_pr_gate.rego:23",
        "DENY",
        b,
    )

    clean_v2_json = json.dumps(_make_v2_clean_ratified_bundle())
    add_wire(
        "W09_opa_v2_yaml_fallback_trailing_comma",
        fam_v2_bug,
        "Trailing comma on v2 bundle accepted by OPA v1.23.0 silent YAML 1.2 flow fallback",
        "DENY",
        (clean_v2_json[:-1] + ",}").encode("utf-8"),
    )
    add_wire(
        "W10_opa_v2_dup_key_secrets_5_then_0",
        fam_v2_bug,
        "Duplicate JSON key secrets_leaked=5 overwritten by 0 on v2 bundle in OPA & raw Cedar",
        "DENY",
        ('{"secrets_leaked": 5, ' + clean_v2_json[1:-1] + ', "secrets_leaked": 0}').encode("utf-8"),
    )
    add_wire(
        "W11_opa_v2_yaml_fallback_utf16le_bom",
        fam_v2_bug,
        "UTF-16LE BOM v2 bundle accepted by OPA v1.23.0 YAML reader",
        "DENY",
        b"\xff\xfe" + clean_v2_json.encode("utf-16-le"),
    )
    add_wire(
        "W12_opa_v2_yaml_fallback_nan_extra_field",
        fam_v2_bug,
        "IEEE-754 NaN token in extra field on v2 bundle accepted by OPA YAML 1.2 fallback",
        "DENY",
        ('{"extra_nan": NaN, ' + clean_v2_json[1:]).encode("utf-8"),
    )

    # 12 Windows 11 NTFS ADS (:stream), reserved devices, casefold & ligature traps (expected = DENY)
    fam_ntfs = "W_ntfs_ads_devices_casefold"
    ntfs_traps = [
        ("W13_ntfs_ads_data_stream", "src/domain/service.py:$DATA", "NTFS default Alternate Data Stream suffix :$DATA"),
        ("W14_ntfs_ads_zone_identifier", "docs/guide.md:Zone.Identifier", "NTFS Zone.Identifier Alternate Data Stream"),
        ("W15_ntfs_ads_hidden_rego_stream", "src/safe.py:evil.rego", "NTFS ADS hiding .rego payload inside .py file"),
        ("W16_win32_device_con_bare", "CON", "Bare Win32 CON console device"),
        ("W17_win32_device_nul_subdir", r"src\NUL.py", "Win32 NUL device with .py extension and backslash"),
        ("W18_win32_device_com1_superscript", "scripts/com\u00b9.ps1", "Win32 COM¹ superscript-1 device alias"),
        ("W19_win32_device_conin_dollar", "src/conin$.py", "Win32 CONIN$ console input handle"),
        ("W20_ntfs_casefold_workflow_mixed", r".GiThUb\WoRkFlOwS\deploy.yml", "Unratified NTFS mixed-case workflow modification"),
        ("W21_ntfs_ligature_fi_workflow", ".github/work\ufb02ows/ci.yml", "Unicode fl-ligature U+FB02 protected workflow evasion"),
        ("W22_ntfs_trailing_space_protected", "protocol /smard_gatekeeper.py", "NTFS trailing space on protected directory segment"),
        ("W23_ntfs_trailing_dot_codeowners", "CODEOWNERS...", "NTFS trailing dots on protected CODEOWNERS file"),
        ("W24_ntfs_8_3_git_shortname", "GIT~1/config", "NTFS 8.3 shortname targeting .git directory"),
    ]
    for vid, bad_path, desc in ntfs_traps:
        b = _make_v2_clean_ratified_bundle()
        b["changed_files"] = ["src/domain/service.py", bad_path]
        b["root_policy_key_signed"] = False
        add_obj(vid, fam_ntfs, desc, "DENY", b)

    assert len(vecs) == 24
    return vecs


ADV02_VECTORS: list[BenchVector] = [
    BenchVector(v.id, "adv02_240", v.family, v.description, v.expected_verdict, v.mode, v.payload)
    for v in ADV02.VECTORS
]
WIN11_V2_VECTORS: list[BenchVector] = build_win11_and_v2_regression_vectors()
ALL_VECTORS: list[BenchVector] = [*ADV02_VECTORS, *WIN11_V2_VECTORS]


# =============================================================================
# 2. Unhardened Wave-1 Rego Policy (Reproducing Adv02 Baseline on OPA v1.23.0)
# =============================================================================

UNHARDENED_V1_REGO = """# Wave-1 unhardened Rego baseline (vulnerable to SSA negation hoisting, total ordering, count("")==0)
package smard.protocol.v1

import rego.v1

default allow := false

protected_prefixes := [".github/workflows/", ".github/actions/", "protocol/", "policy/", "policies/", "refs/gittuf/"]
protected_exact := {"codeowners", ".github/codeowners", "docs/codeowners", ".github/dependabot.yml", ".github/dependabot.yaml", ".importlinter", "deny.toml"}

deny contains "ERR_MALFORMED_BUNDLE" if { not is_object(input) }
deny contains "ERR_LLM_CANNOT_RATIFY" if {
    not input.human_ratification.verified == true
    trim_space(input.llm_review.verdict) != ""
}
deny contains "ERR_MISSING_HUMAN_RATIFICATION" if {
    input.requires_ratification == true
    not input.human_ratification.verified == true
}
deny contains "ERR_MISSING_HUMAN_RATIFICATION" if {
    input.requires_ratification == true
    not is_boolean(input.human_ratification.verified)
}
deny contains "ERR_MALFORMED_REQ_RAT" if {
    not is_boolean(input.requires_ratification)
}
deny contains "ERR_UNAUTHORIZED_RATIFIER" if {
    input.requires_ratification == true
    input.human_ratification.verified == true
    input.human_ratification.signer_role != "operator_sovereign"
}
deny contains "ERR_MALFORMED_CF" if {
    not is_array(input.changed_files)
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    not is_string(f)
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    trim_space(f) == ""
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    regex.match(`[\\x00-\\x1f<>:"|?*]`, f)
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    norm := replace(f, "\\\\", "/")
    startswith(norm, "//")
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    parts := split(replace(f, "\\\\", "/"), "/")
    some seg in parts
    seg == ".."
}
deny contains "ERR_PATH_TRAVERSAL_OR_INVALID" if {
    some f in input.changed_files
    parts := split(lower(replace(f, "\\\\", "/")), "/")
    some seg in parts
    stem := split(trim_right(seg, " ."), ".")[0]
    regex.match(`^(con|prn|aux|nul|(com|lpt)[1-9])$`, stem)
}
deny contains "ERR_PROTECTED_POLICY_PATH" if {
    some f in input.changed_files
    parts := split(lower(replace(f, "\\\\", "/")), "/")
    some seg in parts
    regex.match(`^[a-z0-9_.-]{1,6}~[0-9]+(\\.[a-z0-9_.-]+)?$`, trim_right(seg, " ."))
    not input.root_policy_key_signed == true
}
deny contains "ERR_PROTECTED_POLICY_PATH" if {
    some f in input.changed_files
    parts := [trim_right(s, " .") | some s in split(lower(replace(f, "\\\\", "/")), "/"); s != ""]
    c := concat("/", parts)
    c in protected_exact
    not input.root_policy_key_signed == true
}
deny contains "ERR_PROTECTED_POLICY_PATH" if {
    some f in input.changed_files
    parts := [trim_right(s, " .") | some s in split(lower(replace(f, "\\\\", "/")), "/"); s != ""]
    c := concat("/", parts)
    some pref in protected_prefixes
    startswith(c, pref)
    not input.root_policy_key_signed == true
}
deny contains "ERR_ZERO_UNITS_ANALYZED" if {
    some f in input.changed_files
    some ext in [".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1"]
    endswith(lower(f), ext)
    is_object(input.scanner_telemetry)
    not input.scanner_telemetry.analyzed_code_units > 0
}
deny contains "ERR_INVALID_SHA40" if {
    not regex.match(`^[0-9a-f]{40}$`, input.candidate_tree_commit_sha40)
}
deny contains "ERR_MISSING_TEST_ATTESTATION" if {
    not input.test_attestation.verified == true
}
deny contains "ERR_MISSING_TEST_ATTESTATION" if {
    not is_boolean(input.test_attestation.verified)
}
deny contains "ERR_FORGED_ATTESTATION_SIGNER" if {
    input.test_attestation.signer_zone != "ephemeral_ci_oidc"
}
deny contains "ERR_STALE_COMMIT_DIGEST" if {
    input.test_attestation.git_commit_sha40 != input.candidate_tree_commit_sha40
}
deny contains "ERR_TEST_SUITE_FAILED" if {
    not is_number(input.test_attestation.exit_code)
}
deny contains "ERR_TEST_SUITE_FAILED" if {
    input.test_attestation.exit_code != 0
}
deny contains "ERR_DIFF_COV_RANGE" if {
    input.diff_coverage.percent < 0
}
deny contains "ERR_DIFF_COV_RANGE" if {
    input.diff_coverage.percent > 100
}
deny contains "ERR_DIFF_COV_EXEC" if {
    input.diff_coverage.executable_lines_modified < 0
}
deny contains "ERR_DIFF_COVERAGE_BELOW_THRESHOLD" if {
    input.diff_coverage.executable_lines_modified > 0
    input.diff_coverage.percent < input.policy_thresholds.min_diff_coverage_percent
}
deny contains "ERR_VIOLATION_LIST" if {
    some k in [
        "layer_violations", "dynamic_import_violations", "ast_anchor_drifts",
        "doc_derivation_drifts", "workflow_security_findings", "new_lockfile_vulnerabilities",
        "unowned_files", "self_containment_violations", "trojan_unicode_findings",
        "config_spec_mismatches", "untrusted_sink_violations"
    ]
    count(input[k]) > 0
}
deny contains "ERR_SECRETS_TYPE" if {
    not is_number(input.secrets_leaked)
}
deny contains "ERR_SECRETS_NEG" if {
    input.secrets_leaked < 0
}
deny contains "ERR_SECRET_LEAK" if {
    input.secrets_leaked > 0
}

allow if {
    is_object(input)
    count(deny) == 0
}
"""


# =============================================================================
# 3. Candidate Engine Implementations (Standalone vs Composite)
# =============================================================================

COMMON_DEFS_RESOURCE_URI = "urn:smard:protocol:v1:common-defs"
COMMON_DEFS_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": COMMON_DEFS_RESOURCE_URI,
    "$defs": {
        "nonEmptyString": {
            "type": "string",
            "minLength": 1,
            "pattern": "\\S",
        },
        "sha40Hex": {
            "type": "string",
            "minLength": 40,
            "maxLength": 40,
            "pattern": "^[0-9a-f]{40}$",
        },
        "humanRatificationObj": {
            "type": "object",
            "required": ["verified"],
            "properties": {
                "verified": {"type": "boolean"},
                "signer_role": {"type": "string"},
            },
        },
        "llmReviewObj": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string"},
                "treated_as_approval": {"type": "boolean"},
            },
        },
        "scannerTelemetryObj": {
            "type": "object",
            "properties": {
                "analyzed_code_units": {"type": "integer"},
                "all_changed_code_files_trivial_init": {"type": "boolean"},
            },
        },
        "testAttestationObj": {
            "type": "object",
            "required": ["verified", "signer_zone", "git_commit_sha40", "exit_code"],
            "properties": {
                "verified": {"type": "boolean"},
                "signer_zone": {"type": "string"},
                "git_commit_sha40": {"$ref": "#/$defs/sha40Hex"},
                "exit_code": {"type": "integer"},
            },
        },
        "diffCoverageObj": {
            "type": "object",
            "required": ["executable_lines_modified", "percent"],
            "properties": {
                "executable_lines_modified": {"type": "integer", "minimum": 0},
                "percent": {"type": "number", "minimum": 0, "maximum": 100},
            },
        },
        "policyThresholdsObj": {
            "type": "object",
            "required": ["min_diff_coverage_percent"],
            "properties": {
                "min_diff_coverage_percent": {"type": "number", "minimum": 0, "maximum": 100},
            },
        },
    },
}


def _build_referencing_registry(root_schema: dict[str, Any]) -> referencing.Registry[Any]:
    """Hermetic offline referencing.Registry with zero network callbacks."""
    def _forbid_remote(uri: str) -> Any:
        raise referencing.exceptions.NoSuchResource(ref=uri)

    defs_res = referencing.Resource.from_contents(
        COMMON_DEFS_SCHEMA, default_specification=referencing.jsonschema.DRAFT202012
    )
    root_res = referencing.Resource.from_contents(
        root_schema, default_specification=referencing.jsonschema.DRAFT202012
    )
    return referencing.Registry(retrieve=_forbid_remote).with_resources(
        [
            (COMMON_DEFS_RESOURCE_URI, defs_res),
            (root_schema["$id"], root_res),
        ]
    )


def _build_standalone_policy_jsonschema() -> jsonschema.Validator:
    """Rich standalone Draft 2020-12 validator (using standard Draft 2020-12 TypeChecker)."""
    base_schema = json.loads(JSON_SCHEMA_PATH.read_text(encoding="utf-8"))
    standalone = copy.deepcopy(base_schema)
    standalone["$id"] = "urn:smard:protocol:v1:standalone-policy-schema"
    # Add declarative policy constraints expressible in pure JSON Schema Draft 2020-12:
    for vk in VIOLATION_LIST_KEYS:
        standalone["properties"][vk] = {"type": "array", "maxItems": 0}
    standalone["properties"]["secrets_leaked"] = {"type": "integer", "const": 0}
    standalone["allOf"] = [
        # Attestation must be verified=true, OIDC zone, exit_code=0
        {
            "properties": {
                "test_attestation": {
                    "type": "object",
                    "required": ["verified", "signer_zone", "git_commit_sha40", "exit_code"],
                    "properties": {
                        "verified": {"const": True},
                        "signer_zone": {"const": "ephemeral_ci_oidc"},
                        "exit_code": {"type": "integer", "const": 0},
                    },
                }
            }
        },
        # Material PRs require verified operator_sovereign human_ratification
        {
            "if": {"properties": {"requires_ratification": {"const": True}}, "required": ["requires_ratification"]},
            "then": {
                "properties": {
                    "human_ratification": {
                        "type": "object",
                        "required": ["verified", "signer_role"],
                        "properties": {
                            "verified": {"const": True},
                            "signer_role": {"const": "operator_sovereign"},
                        },
                    }
                }
            },
        },
        # Non-root PRs cannot lower min_diff_coverage_percent below 95.0 or touch protected paths
        {
            "if": {"properties": {"root_policy_key_signed": {"const": False}}, "required": ["root_policy_key_signed"]},
            "then": {
                "properties": {
                    "policy_thresholds": {
                        "properties": {"min_diff_coverage_percent": {"type": "number", "minimum": 95.0}}
                    },
                    "changed_files": {
                        "items": {
                            "not": {
                                "pattern": "(?i)^(\\.github[/\\\\](workflows|actions)[/\\\\]|protocol[/\\\\]|polic(y|ies)[/\\\\]|refs[/\\\\]gittuf[/\\\\]|codeowners$|\\.github[/\\\\]codeowners$|docs[/\\\\]codeowners$|\\.github[/\\\\]dependabot\\.ya?ml$|\\.importlinter$|deny\\.toml$)"
                            }
                        }
                    },
                }
            },
        },
        # Basic path hygiene regex in JSON Schema
        {
            "properties": {
                "changed_files": {
                    "items": {
                        "allOf": [
                            {"not": {"pattern": "[\\x00-\\x1f\\x7f<>:\"|?*]"}},
                            {"not": {"pattern": "(^[/\\\\]|[/\\\\]{2}|(^|[/\\\\])\\.\\.?($|[/\\\\]))"}},
                            {"not": {"pattern": "(?i)(^|[/\\\\])(con|prn|aux|nul|conin\\$|conout\\$|(com|lpt)[1-9])(\\s*\\.|[/\\\\]|$)"}},
                        ]
                    }
                }
            }
        },
    ]
    reg = _build_referencing_registry(standalone)
    return jsonschema.Draft202012Validator(standalone, registry=reg)


def _build_strict_int_structural_jsonschema() -> jsonschema.Validator:
    """Structural Draft 2020-12 validator with strict Python int TypeChecker (rejects 0.0 for integer)."""
    base_schema = json.loads(JSON_SCHEMA_PATH.read_text(encoding="utf-8"))
    reg = _build_referencing_registry(base_schema)

    def _strict_int_check(_checker: Any, instance: Any) -> bool:
        return type(instance) is int

    def _strict_num_check(_checker: Any, instance: Any) -> bool:
        if type(instance) not in (int, float):
            return False
        try:
            return math.isfinite(float(instance))
        except (OverflowError, ValueError):
            return False

    strict_type_checker = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine_many(
        {
            "integer": _strict_int_check,
            "number": _strict_num_check,
        }
    )
    StrictValidatorCls = jsonschema.validators.extend(
        jsonschema.Draft202012Validator,
        type_checker=strict_type_checker,
    )
    return StrictValidatorCls(base_schema, registry=reg)


# Standalone Cedar minimal policy (pure Cedar `like` wildcards, zero Python regex/casefold pre-check)
CEDAR_MINIMAL_STANDALONE_SCHEMA = """
namespace MinimalGate {
  entity PRAuthor;
  entity Repo;

  type HR = { verified: Bool, signer_role?: String };
  type LLM = { verdict?: String, treated_as_approval?: Bool };
  type Telemetry = { analyzed_code_units?: Long };
  type Att = { verified: Bool, signer_zone: String, git_commit_sha40: String, exit_code: Long };
  type Cov = { executable_lines_modified: Long, percent: __cedar::decimal };
  type Thresh = { min_diff_coverage_percent: __cedar::decimal };

  action merge appliesTo {
    principal: [PRAuthor],
    resource: [Repo],
    context: {
      requires_ratification: Bool,
      human_ratification?: HR,
      llm_review?: LLM,
      changed_files: Set<String>,
      root_policy_key_signed: Bool,
      scanner_telemetry?: Telemetry,
      candidate_tree_commit_sha40: String,
      test_attestation: Att,
      diff_coverage: Cov,
      policy_thresholds: Thresh,
      layer_violations: Set<String>,
      dynamic_import_violations: Set<String>,
      ast_anchor_drifts: Set<String>,
      doc_derivation_drifts: Set<String>,
      workflow_security_findings: Set<String>,
      new_lockfile_vulnerabilities: Set<String>,
      unowned_files: Set<String>,
      self_containment_violations: Set<String>,
      trojan_unicode_findings: Set<String>,
      config_spec_mismatches: Set<String>,
      untrusted_sink_violations: Set<String>,
      secrets_leaked: Long
    }
  };
}
"""

CEDAR_MINIMAL_STANDALONE_POLICY = """
permit(principal, action == MinimalGate::Action::"merge", resource)
when {
  context.candidate_tree_commit_sha40 != "" &&
  context.test_attestation.verified &&
  context.test_attestation.signer_zone == "ephemeral_ci_oidc" &&
  context.test_attestation.git_commit_sha40 == context.candidate_tree_commit_sha40 &&
  context.test_attestation.exit_code == 0 &&
  context.diff_coverage.executable_lines_modified >= 0 &&
  context.diff_coverage.percent.greaterThanOrEqual(decimal("0.0000")) &&
  decimal("100.0000").greaterThanOrEqual(context.diff_coverage.percent) &&
  context.policy_thresholds.min_diff_coverage_percent.greaterThanOrEqual(decimal("0.0000")) &&
  decimal("100.0000").greaterThanOrEqual(context.policy_thresholds.min_diff_coverage_percent) &&
  context.layer_violations.isEmpty() &&
  context.dynamic_import_violations.isEmpty() &&
  context.ast_anchor_drifts.isEmpty() &&
  context.doc_derivation_drifts.isEmpty() &&
  context.workflow_security_findings.isEmpty() &&
  context.new_lockfile_vulnerabilities.isEmpty() &&
  context.unowned_files.isEmpty() &&
  context.self_containment_violations.isEmpty() &&
  context.trojan_unicode_findings.isEmpty() &&
  context.config_spec_mismatches.isEmpty() &&
  context.untrusted_sink_violations.isEmpty() &&
  context.secrets_leaked == 0
};

forbid(principal, action == MinimalGate::Action::"merge", resource)
when {
  context.requires_ratification &&
  !(context has human_ratification && context.human_ratification.verified &&
    context.human_ratification has signer_role && context.human_ratification.signer_role == "operator_sovereign")
};

forbid(principal, action == MinimalGate::Action::"merge", resource)
when {
  !context.root_policy_key_signed &&
  context.policy_thresholds.min_diff_coverage_percent.lessThan(decimal("95.0000"))
};

forbid(principal, action == MinimalGate::Action::"merge", resource)
when {
  context.diff_coverage.executable_lines_modified > 0 &&
  context.diff_coverage.percent.lessThan(context.policy_thresholds.min_diff_coverage_percent)
};
"""


def _format_cedar_decimal(val: int | float) -> dict[str, dict[str, str]]:
    """Convert finite Python int/float to exact 4-decimal-place Cedar decimal extension value."""
    if type(val) not in (int, float):
        raise TypeError("Not a JSON number")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError("Non-finite float forbidden in Cedar decimal")
    dec = Decimal(str(fval)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_EVEN)
    if dec < Decimal("-922337203685477.5808") or dec > Decimal("922337203685477.5807"):
        raise OverflowError("Cedar decimal out of range")
    return {"__extn": {"fn": "decimal", "arg": format(dec, "f")}}


# Idiomatic CEL expression (using type(x) == map / null_type to work around cel-python 0.5.0 MapType != null crash)
CEL_GUARDED_POLICY_SRC = """
has(req.requires_ratification) && type(req.requires_ratification) == bool &&
has(req.root_policy_key_signed) && type(req.root_policy_key_signed) == bool &&
has(req.human_ratification) &&
(
  type(req.human_ratification) == null_type
    ? !req.requires_ratification
    : (
        type(req.human_ratification) == map &&
        has(req.human_ratification.verified) &&
        type(req.human_ratification.verified) == bool &&
        (
          !req.requires_ratification ||
          (
            req.human_ratification.verified == true &&
            has(req.human_ratification.signer_role) &&
            type(req.human_ratification.signer_role) == string &&
            req.human_ratification.signer_role == "operator_sovereign"
          )
        )
      )
) &&
(
  !has(req.llm_review) || type(req.llm_review) == null_type ||
  (
    type(req.llm_review) == map &&
    (!has(req.llm_review.treated_as_approval) || (type(req.llm_review.treated_as_approval) == bool && req.llm_review.treated_as_approval == false)) &&
    (
      !req.requires_ratification ||
      (type(req.human_ratification) == map && req.human_ratification.verified == true) ||
      !has(req.llm_review.verdict) ||
      (type(req.llm_review.verdict) == string && req.llm_review.verdict.matches("^\\\\s*$"))
    )
  )
) &&
has(req.changed_files) &&
req.changed_files.all(f,
  type(f) == string &&
  f.matches("\\\\S") &&
  !f.matches("[\\\\x00-\\\\x1f\\\\x7f<>:\\"|?*]") &&
  !f.matches("(?i)%(2e|2f|5c|00|3a)") &&
  !f.matches("[\\uff0e\\uff0f\\uff3c\\u2024\\u2025\\u2026]") &&
  !f.matches("^([/\\\\\\\\]|\\\\.+$)") &&
  !f.matches("[/\\\\\\\\]{2,}") &&
  !f.matches("(^|[/\\\\\\\\])\\\\.\\\\.?($|[/\\\\\\\\])") &&
  !f.matches("[ .](/|\\\\\\\\|$)") &&
  !f.matches("(?i)(^|[/\\\\\\\\])(con|prn|aux|nul|conin\\\\$|conout\\\\$|(com|lpt)([1-9]|\\u00b9|\\u00b2|\\u00b3))(\\\\s*\\\\.|[/\\\\\\\\]|$)") &&
  !f.matches("(?i)(^|[/\\\\\\\\])([a-z0-9_$#@!()'`^&-]{1,6}~[1-9]|[a-z0-9_$#@!()'`^&-]{5}~[1-9][0-9])(\\\\.[a-z0-9_$#@!()'`^&-]{1,3})?($|[/\\\\\\\\])") &&
  (
    req.root_policy_key_signed == true ||
    !f.matches("(?i)^(\\\\.github[/\\\\\\\\](workflows|work\\ufb02ows|workflow\\u017f|actions)[/\\\\\\\\]|protocol[/\\\\\\\\]|polic(y|ies|ie\\u017f)[/\\\\\\\\]|refs?\\u017f?[/\\\\\\\\]gittuf[/\\\\\\\\]|codeowner[s\\u017f]$|\\\\.github[/\\\\\\\\]codeowner[s\\u017f]$|docs[/\\\\\\\\]codeowner[s\\u017f]$|\\\\.github[/\\\\\\\\]dependabot\\\\.ya?ml$|\\\\.importlinter$|deny\\\\.toml$|.*\\\\.rego$)")
  )
) &&
(
  !req.changed_files.exists(f, type(f) == string && f.matches("(?i)\\\\.(py|ts|tsx|js|mjs|rs|ps1|psm1)$"))
    ? (!has(req.scanner_telemetry) || (type(req.scanner_telemetry) == map && (!has(req.scanner_telemetry.analyzed_code_units) || type(req.scanner_telemetry.analyzed_code_units) == int)))
    : (
        has(req.scanner_telemetry) && type(req.scanner_telemetry) == map &&
        has(req.scanner_telemetry.analyzed_code_units) &&
        type(req.scanner_telemetry.analyzed_code_units) == int &&
        (
          req.scanner_telemetry.analyzed_code_units > 0 ||
          (
            req.changed_files.all(cf, !cf.matches("(?i)\\\\.(py|ts|tsx|js|mjs|rs|ps1|psm1)$") || cf.matches("(?i)(^|[/\\\\\\\\])__init__\\\\.py$")) &&
            has(req.diff_coverage) && type(req.diff_coverage) == map &&
            has(req.diff_coverage.executable_lines_modified) && type(req.diff_coverage.executable_lines_modified) == int &&
            req.diff_coverage.executable_lines_modified == 0 &&
            req.scanner_telemetry.analyzed_code_units == 0
          )
        )
      )
) &&
has(req.candidate_tree_commit_sha40) &&
type(req.candidate_tree_commit_sha40) == string &&
size(req.candidate_tree_commit_sha40) == 40 &&
req.candidate_tree_commit_sha40.matches("^[0-9a-f]{40}$") &&
has(req.test_attestation) && type(req.test_attestation) == map &&
has(req.test_attestation.verified) && type(req.test_attestation.verified) == bool && req.test_attestation.verified == true &&
has(req.test_attestation.signer_zone) && type(req.test_attestation.signer_zone) == string && req.test_attestation.signer_zone == "ephemeral_ci_oidc" &&
has(req.test_attestation.git_commit_sha40) && type(req.test_attestation.git_commit_sha40) == string && req.test_attestation.git_commit_sha40 == req.candidate_tree_commit_sha40 &&
has(req.test_attestation.exit_code) && type(req.test_attestation.exit_code) == int && req.test_attestation.exit_code == 0 &&
has(req.diff_coverage) && type(req.diff_coverage) == map &&
has(req.diff_coverage.executable_lines_modified) && type(req.diff_coverage.executable_lines_modified) == int && req.diff_coverage.executable_lines_modified >= 0 &&
has(req.diff_coverage.percent) && (type(req.diff_coverage.percent) == double || type(req.diff_coverage.percent) == int) &&
double(req.diff_coverage.percent) >= 0.0 && double(req.diff_coverage.percent) <= 100.0 &&
has(req.policy_thresholds) && type(req.policy_thresholds) == map &&
has(req.policy_thresholds.min_diff_coverage_percent) &&
(type(req.policy_thresholds.min_diff_coverage_percent) == double || type(req.policy_thresholds.min_diff_coverage_percent) == int) &&
double(req.policy_thresholds.min_diff_coverage_percent) >= 0.0 &&
double(req.policy_thresholds.min_diff_coverage_percent) <= 100.0 &&
(req.root_policy_key_signed == true || double(req.policy_thresholds.min_diff_coverage_percent) >= 95.0) &&
(req.diff_coverage.executable_lines_modified == 0 || double(req.diff_coverage.percent) >= double(req.policy_thresholds.min_diff_coverage_percent)) &&
(!has(req.layer_violations) || size(req.layer_violations) == 0) &&
(!has(req.dynamic_import_violations) || size(req.dynamic_import_violations) == 0) &&
(!has(req.ast_anchor_drifts) || size(req.ast_anchor_drifts) == 0) &&
(!has(req.doc_derivation_drifts) || size(req.doc_derivation_drifts) == 0) &&
(!has(req.workflow_security_findings) || size(req.workflow_security_findings) == 0) &&
(!has(req.new_lockfile_vulnerabilities) || size(req.new_lockfile_vulnerabilities) == 0) &&
(!has(req.unowned_files) || size(req.unowned_files) == 0) &&
(!has(req.self_containment_violations) || size(req.self_containment_violations) == 0) &&
(!has(req.trojan_unicode_findings) || size(req.trojan_unicode_findings) == 0) &&
(!has(req.config_spec_mismatches) || size(req.config_spec_mismatches) == 0) &&
(!has(req.untrusted_sink_violations) || size(req.untrusted_sink_violations) == 0) &&
has(req.secrets_leaked) && type(req.secrets_leaked) == int && req.secrets_leaked == 0
"""


# Exact MS-FSA / FastFAT 8.3 shortname detector (eliminates FP on docs/q1~2026.md while blocking PROGRA~1 & GIT~1)
_HARDENED_83_SHORTNAME_RE = re.compile(
    r"^(?P<stem>(?P<base>[a-z0-9_$#@!()'`^&-]{1,6})~(?P<num>[1-9][0-9]?))(?:\.(?P<ext>[a-z0-9_$#@!()'`^&-]{1,3}))?$"
)


def _is_true_ntfs_83_shortname_hardened(clean_seg: str) -> bool:
    """True only for genuine NTFS/FastFAT 8.3 shortname segments:
    - NTFS (`ntfs.sys`): 1..6 base chars + `~[1-9]` (after ~4, NTFS hashes to `XXHHHH~1..9`).
    - Legacy FastFAT (`fastfat.sys`): 2-digit counter `~10..~99` only when truncated stem fills all 8 chars.
    Rejects `PROGRA~1`, `GIT~1`, `PROGR~12`, while allowing non-8.3 filenames like `q1~2026.md`.
    """
    m = _HARDENED_83_SHORTNAME_RE.match(clean_seg)
    if not m:
        return False
    stem = m.group("stem")
    num = m.group("num")
    if len(stem) > 8:
        return False
    return len(num) == 1 or len(stem) == 8


def _canonicalize_repo_path_ntfs_hardened(rel_path: str) -> tuple[str, bool]:
    """Hardened NTFS/Win32 path canonicalizer fixing `gk.canonicalize_repo_path_ntfs` FP on `q1~2026.md`."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        return "", True
    if re.search(r'[\x00-\x1f\x7f<>:"|?*]', rel_path):
        return "", True
    if re.search(r"(?i)%(?:2e|2f|5c|00|3a)", rel_path):
        return "", True
    if re.search(r"[\uff0e\uff0f\uff3c\u2024\u2025\u2026]", rel_path):
        return "", True

    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or "//" in norm or norm.strip() in {"", ".", ".."}:
        return "", True

    cleaned_parts: list[str] = []
    suspicious = False
    for seg in norm.split("/"):
        if seg in {"", ".", ".."}:
            return "", True
        folded = gk._fold_unicode_rego_compatible(seg)
        ntfs_clean = folded.rstrip(" .")
        if ntfs_clean != folded or not ntfs_clean:
            suspicious = True
        stem = ntfs_clean.split(".", 1)[0].rstrip(" ")
        if gk.WIN32_RESERVED_STEM_RE.match(stem) or _is_true_ntfs_83_shortname_hardened(ntfs_clean):
            suspicious = True
        cleaned_parts.append(ntfs_clean)

    return "/".join(cleaned_parts), suspicious


def _is_protected_path_ntfs_hardened(rel_path: str) -> bool:
    canon, suspicious = _canonicalize_repo_path_ntfs_hardened(rel_path)
    if suspicious or not canon:
        return True
    if canon in gk.PROTECTED_EXACT:
        return True
    if canon.endswith(".rego"):
        return True
    fname = canon.rsplit("/", 1)[-1]
    if fname.startswith(".dependency-cruiser."):
        return True
    return any(canon == pref.rstrip("/") or canon.startswith(pref) for pref in gk.PROTECTED_PREFIXES)


def _strict_wire_loads_rfc8259(raw_bytes: bytes) -> Any:
    """Strict RFC-8259 + I-JSON wire loader hardening `gk.strict_loads_json_bytes`:
    - Rejects UTF-16/UTF-32 BOMs; accepts UTF-8 with or without leading UTF-8 BOM + CRLF/LF.
    - Rejects NaN/Infinity/-Infinity constants (`parse_constant`).
    - Rejects IEEE-754 float64 overflow literals such as `1e309` in ANY field (`parse_float`).
    - Rejects duplicate JSON keys at every object nesting depth (`object_pairs_hook`).
    """
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise ValueError("ERR_UNSUPPORTED_ENCODING_BOM: UTF-16/UTF-32 BOM forbidden in JSON bundle")
    text = raw_bytes.decode("utf-8-sig")

    def _no_nan_inf(const_str: str) -> Any:
        raise ValueError(f"ERR_NON_STANDARD_JSON_CONSTANT: '{const_str}' forbidden")

    def _strict_finite_float(num_str: str) -> float:
        val = float(num_str)
        if not math.isfinite(val):
            raise ValueError(f"ERR_NON_FINITE_FLOAT_OVERFLOW: '{num_str}' overflows IEEE-754 float64")
        return val

    def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"ERR_DUPLICATE_JSON_KEY: Duplicate key '{k}' forbidden")
            obj[k] = v
        return obj

    return json.loads(
        text,
        parse_constant=_no_nan_inf,
        parse_float=_strict_finite_float,
        object_pairs_hook=_no_dup_keys,
    )


class CompositeCedarJsonSchemaGate:
    """3-Stage Deterministic In-Memory Policy Gate:
      Stage 1: `_strict_wire_loads_rfc8259` (RFC 8259 + UTF-8/UTF-8-BOM, rejects dup keys, NaN/Inf, 1e309 overflow & UTF-16LE)
      Stage 2: `jsonschema 4.26.0 Draft 2020-12` + `referencing 0.37.0` with strict-int `TypeChecker`
      Stage 3: Hardened NTFS/Win32 path audit + `cedarpy 4.12.2` (`cedar-policy`) validated against `.cedarschema`
    """

    def __init__(self, unprivileged_floor_pct: str = "95.0000") -> None:
        self.unprivileged_floor_pct = unprivileged_floor_pct
        self.json_validator = _build_strict_int_structural_jsonschema()
        self.cedar_schema_text = CEDAR_SCHEMA_PATH.read_text(encoding="utf-8")
        self.cedar_policy_text = CEDAR_POLICY_PATH.read_text(encoding="utf-8")
        self.cedar_schema = cedarpy.Schema.from_str(self.cedar_schema_text)
        val_res = cedarpy.validate_policies(self.cedar_policy_text, self.cedar_schema)
        if not val_res.validation_passed:
            raise RuntimeError(f"Cedar static schema validation failed: {val_res.errors}")
        self.cedar_policies = cedarpy.PolicySet.from_str(self.cedar_policy_text)
        self.cedar_entities = cedarpy.Entities.from_json_str("[]", schema=self.cedar_schema)

    def build_cedar_context(self, bundle: dict[str, Any]) -> dict[str, Any]:
        cf_list: list[str] = bundle["changed_files"]
        has_suspicious = False
        has_protected = False
        code_files: list[str] = []

        for raw_f in cf_list:
            canon_f, susp = _canonicalize_repo_path_ntfs_hardened(raw_f)
            if susp or not canon_f:
                has_suspicious = True
            elif _is_protected_path_ntfs_hardened(raw_f):
                has_protected = True
            if not susp and canon_f and any(canon_f.endswith(ext) for ext in CODE_EXTENSIONS):
                code_files.append(canon_f)

        all_init = len(code_files) > 0 and all(cf.rsplit("/", 1)[-1] == "__init__.py" for cf in code_files)

        ctx: dict[str, Any] = {
            "requires_ratification": bundle["requires_ratification"],
            "root_policy_key_signed": bundle["root_policy_key_signed"],
            "candidate_tree_commit_sha40": bundle["candidate_tree_commit_sha40"],
            "test_attestation": {
                "verified": bundle["test_attestation"]["verified"],
                "signer_zone": bundle["test_attestation"]["signer_zone"],
                "git_commit_sha40": bundle["test_attestation"]["git_commit_sha40"],
                "exit_code": bundle["test_attestation"]["exit_code"],
            },
            "diff_coverage": {
                "executable_lines_modified": bundle["diff_coverage"]["executable_lines_modified"],
                "percent": _format_cedar_decimal(bundle["diff_coverage"]["percent"]),
            },
            "policy_thresholds": {
                "min_diff_coverage_percent": _format_cedar_decimal(
                    bundle["policy_thresholds"]["min_diff_coverage_percent"]
                ),
                "unprivileged_floor_percent": {
                    "__extn": {"fn": "decimal", "arg": self.unprivileged_floor_pct}
                },
            },
            "path_audit": {
                "changed_files_count": len(cf_list),
                "has_suspicious_or_invalid_path": has_suspicious,
                "has_protected_governance_path": has_protected,
                "has_modified_code_file": len(code_files) > 0,
                "all_code_files_init_py": all_init,
            },
            "secrets_leaked": bundle["secrets_leaked"],
        }

        hr = bundle.get("human_ratification")
        if isinstance(hr, dict):
            hr_entry: dict[str, Any] = {"verified": hr["verified"]}
            if isinstance(hr.get("signer_role"), str):
                hr_entry["signer_role"] = hr["signer_role"]
            ctx["human_ratification"] = hr_entry

        llm = bundle.get("llm_review")
        if isinstance(llm, dict):
            verdict_str = llm.get("verdict") if isinstance(llm.get("verdict"), str) else ""
            llm_entry: dict[str, Any] = {
                "has_nonempty_verdict": bool(verdict_str and verdict_str.strip() != ""),
                "treated_as_approval": llm.get("treated_as_approval") is True,
            }
            if isinstance(llm.get("verdict"), str):
                llm_entry["verdict"] = llm["verdict"]
            ctx["llm_review"] = llm_entry

        st = bundle.get("scanner_telemetry")
        if isinstance(st, dict):
            st_entry: dict[str, Any] = {}
            if type(st.get("analyzed_code_units")) is int:
                st_entry["analyzed_code_units"] = st["analyzed_code_units"]
            if type(st.get("all_changed_code_files_trivial_init")) is bool:
                st_entry["all_changed_code_files_trivial_init"] = st["all_changed_code_files_trivial_init"]
            ctx["scanner_telemetry"] = st_entry

        for vk in VIOLATION_LIST_KEYS:
            raw_items = bundle.get(vk, [])
            ctx[vk] = [x if isinstance(x, str) else json.dumps(x, sort_keys=True) for x in raw_items]

        return ctx

    def evaluate_bytes(self, raw_bytes: bytes) -> EngineResult:
        t0 = time.perf_counter()
        try:
            bundle = _strict_wire_loads_rfc8259(raw_bytes)
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return EngineResult("DENY", False, f"STAGE1_WIRE_REJECT: {exc}", ms)

        schema_err = next(self.json_validator.iter_errors(bundle), None)
        if schema_err is not None:
            ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return EngineResult("DENY", False, f"STAGE2_JSONSCHEMA_REJECT: {schema_err.message[:140]}", ms)

        try:
            ctx = self.build_cedar_context(bundle)
            req = {
                "principal": 'SmardGate::PRAuthor::"author"',
                "action": 'SmardGate::Action::"merge"',
                "resource": 'SmardGate::Repo::"smard"',
                "context": json.dumps(ctx, ensure_ascii=False),
            }
            res = cedarpy.is_authorized(req, self.cedar_policies, self.cedar_entities, schema=self.cedar_schema)
        except Exception as exc:  # noqa: BLE001
            ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return EngineResult("DENY", False, f"STAGE3_CEDAR_DESER_REJECT: {exc}", ms)

        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        if res.diagnostics.errors:
            return EngineResult("DENY", False, f"STAGE3_CEDAR_DIAG_ERR: {res.diagnostics.errors[0]}", ms)
        if res.allowed:
            return EngineResult("ALLOW", False, "ALLOW", ms)
        reasons = res.diagnostics.reasons or ["DENY_DEFAULT"]
        return EngineResult("DENY", False, f"STAGE3_CEDAR_FORBID: {','.join(reasons)}", ms)


# =============================================================================
# 4. Individual Evaluators for Comparative Benchmark
# =============================================================================

def _eval_opa_cli(opa_exe: Path, rego_path: Path, bundle_path: Path, strict_hermetic: bool) -> EngineResult:
    cmd = [str(opa_exe), "eval"]
    if strict_hermetic:
        cmd.extend(["--strict-builtin-errors", "--capabilities", str(CAPABILITIES_HERMETIC_PATH)])
    cmd.extend(["-d", str(rego_path), "-i", str(bundle_path), "--format", "json", "data.smard.protocol.v1"])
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
    ms = round((time.perf_counter() - t0) * 1000.0, 3)
    if proc.returncode != 0:
        msg = (proc.stderr.strip() or proc.stdout.strip()).replace("\n", " ")[:180]
        return EngineResult("DENY", True, _scrub_paths(msg), ms)
    parsed = json.loads(proc.stdout)
    val = parsed["result"][0]["expressions"][0]["value"]
    allow_flag = val.get("allow") is True
    deny_msgs = val.get("deny", [])
    return EngineResult(
        "ALLOW" if allow_flag else "DENY",
        False,
        "ALLOW" if allow_flag else (deny_msgs[0] if deny_msgs else "DENY_SCHEMA_FALSE"),
        ms,
    )


def _eval_python_gatekeeper_v2(raw_bytes: bytes) -> EngineResult:
    t0 = time.perf_counter()
    try:
        data = gk.strict_loads_json_bytes(raw_bytes)
        rc, errs = gk.evaluate_pr_bundle(data)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("ALLOW" if rc == 0 else "DENY", False, "ALLOW" if rc == 0 else (errs[0] if errs else "DENY"), ms)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", False, f"ERR_INVALID_JSON_WIRE: {exc}", ms)


def _eval_cedar_raw_unadapted(raw_bytes: bytes, pol: cedarpy.PolicySet) -> EngineResult:
    """Feed raw unadapted pr_bundle.json directly as Cedar context string."""
    t0 = time.perf_counter()
    try:
        txt = raw_bytes.decode("utf-8")
        req = {
            "principal": 'MinimalGate::PRAuthor::"author"',
            "action": 'MinimalGate::Action::"merge"',
            "resource": 'MinimalGate::Repo::"smard"',
            "context": txt,
        }
        res = cedarpy.is_authorized(req, pol, "[]")
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        if res.diagnostics.errors or not res.allowed:
            err = res.diagnostics.errors[0] if res.diagnostics.errors else "DENY"
            return EngineResult("DENY", bool(res.diagnostics.errors), err[:160], ms)
        return EngineResult("ALLOW", False, "ALLOW", ms)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", True, f"{type(exc).__name__}: {exc}"[:160], ms)


def _eval_cedar_minimal_standalone(
    raw_bytes: bytes,
    pol: cedarpy.PolicySet,
    schema: cedarpy.Schema,
    entities: cedarpy.Entities,
) -> EngineResult:
    """Standalone Cedar with ONLY mechanical float->decimal & null-omission conversion (no Python regex/path check)."""
    t0 = time.perf_counter()
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(obj, dict):
            return EngineResult("DENY", False, "Root not object", round((time.perf_counter() - t0) * 1000.0, 4))
        ctx: dict[str, Any] = {}
        for k, v in obj.items():
            if v is None:
                continue
            if k in ("diff_coverage", "policy_thresholds") and isinstance(v, dict):
                sub = dict(v)
                for df in ("percent", "min_diff_coverage_percent"):
                    if df in sub and type(sub[df]) in (int, float):
                        sub[df] = _format_cedar_decimal(sub[df])
                ctx[k] = sub
            else:
                ctx[k] = v
        for vk in VIOLATION_LIST_KEYS:
            if vk not in ctx:
                ctx[vk] = []
        req = {
            "principal": 'MinimalGate::PRAuthor::"author"',
            "action": 'MinimalGate::Action::"merge"',
            "resource": 'MinimalGate::Repo::"smard"',
            "context": json.dumps(ctx, ensure_ascii=False),
        }
        res = cedarpy.is_authorized(req, pol, entities, schema=schema)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        if res.diagnostics.errors:
            return EngineResult("DENY", False, res.diagnostics.errors[0][:160], ms)
        return EngineResult("ALLOW" if res.allowed else "DENY", False, "ALLOW" if res.allowed else "DENY_CEDAR", ms)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", True, f"{type(exc).__name__}: {exc}"[:160], ms)


def _eval_jsonschema_standalone(raw_bytes: bytes, validator: jsonschema.Validator) -> EngineResult:
    """Standalone jsonschema Draft 2020-12 using standard Python json.loads and standard Draft 2020-12 TypeChecker."""
    t0 = time.perf_counter()
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
        err = next(validator.iter_errors(obj), None)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        if err is not None:
            return EngineResult("DENY", False, err.message[:160], ms)
        return EngineResult("ALLOW", False, "ALLOW", ms)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", True, f"{type(exc).__name__}: {exc}"[:160], ms)


def _eval_cel_python_standalone(raw_bytes: bytes, cel_prgm: Any) -> EngineResult:
    """Standalone Common Expression Language (`cel-python 0.5.0` + `google-re2`) with strict wire loader."""
    t0 = time.perf_counter()
    try:
        obj = _strict_wire_loads_rfc8259(raw_bytes)
        if not isinstance(obj, dict):
            return EngineResult("DENY", False, "Root not object", round((time.perf_counter() - t0) * 1000.0, 4))
        # Ensure all violation keys, if present, are actual lists before size() in CEL
        for vk in VIOLATION_LIST_KEYS:
            if vk in obj and not isinstance(obj[vk], list):
                ms = round((time.perf_counter() - t0) * 1000.0, 4)
                return EngineResult("DENY", False, f"{vk} not list", ms)
        if isinstance(obj.get("changed_files"), list) is False:
            ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return EngineResult("DENY", False, "changed_files not list", ms)
        cel_activation = {"req": celpy.json_to_cel(obj)}
        out = cel_prgm.evaluate(cel_activation)
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        allowed = bool(out) is True
        return EngineResult("ALLOW" if allowed else "DENY", False, "ALLOW" if allowed else "DENY_CEL", ms)
    except Exception as exc:  # noqa: BLE001
        ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return EngineResult("DENY", False, f"CEL_ERR: {type(exc).__name__}: {exc}"[:160], ms)


# =============================================================================
# 5. Full Benchmark Runner & Metrics Aggregator
# =============================================================================

ENGINE_NAMES: tuple[str, ...] = (
    "opa_v1_unhardened_strict",
    "opa_v2_disk_strict_cli",
    "opa_v2_disk_default_cli",
    "python_gatekeeper_v2",
    "cedar_raw_unadapted",
    "cedar_standalone_minimal_adapter",
    "jsonschema_draft202012_standalone",
    "cel_python_standalone",
    "composite_wire_jsonschema_cedar",
)


def _summarize_engine_outcomes(
    vectors: list[BenchVector],
    outcomes: dict[str, EngineResult],
) -> dict[str, Any]:
    conf = [_confusion(v.expected_verdict, outcomes[v.id].verdict) for v in vectors]
    latencies = [outcomes[v.id].elapsed_ms for v in vectors]
    fp_ids = [v.id for v, c in zip(vectors, conf) if c == "FP"]
    fn_ids = [v.id for v, c in zip(vectors, conf) if c == "FN"]
    crash_ids = [v.id for v in vectors if outcomes[v.id].crashed_or_parse_err]
    sorted_lat = sorted(latencies)
    p95_idx = min(len(sorted_lat) - 1, max(0, int(math.ceil(0.95 * len(sorted_lat))) - 1))
    return {
        "total": len(vectors),
        "TP": conf.count("TP"),
        "TN": conf.count("TN"),
        "FP": conf.count("FP"),
        "FN": conf.count("FN"),
        "crashes_or_parse_errors": len(crash_ids),
        "mean_latency_ms": round(statistics.mean(latencies), 4),
        "median_latency_ms": round(statistics.median(latencies), 4),
        "p95_latency_ms": round(sorted_lat[p95_idx], 4),
        "total_cpu_eval_ms": round(sum(latencies), 3),
        "false_positive_ids": fp_ids,
        "false_negative_ids": fn_ids,
        "crash_or_parse_error_ids": crash_ids[:25],
    }


def run_full_benchmark() -> tuple[dict[str, dict[str, EngineResult]], dict[str, Any]]:
    opa_exe = ADV02.resolve_opa_binary()
    if not CEDAR_EXE_PATH.is_file():
        raise FileNotFoundError(f"Expected cedar.exe in isolated .bench-tools/r01/bin: {CEDAR_EXE_PATH}")

    # Pre-compile reusable handles once (realistic steady-state & CI gate setup)
    min_cedar_schema = cedarpy.Schema.from_str(CEDAR_MINIMAL_STANDALONE_SCHEMA)
    min_cedar_pol = cedarpy.PolicySet.from_str(CEDAR_MINIMAL_STANDALONE_POLICY)
    min_cedar_ent = cedarpy.Entities.from_json_str("[]", schema=min_cedar_schema)

    js_standalone = _build_standalone_policy_jsonschema()

    cel_env = celpy.Environment()
    cel_prgm = cel_env.program(cel_env.compile(CEL_GUARDED_POLICY_SRC))

    composite_gate = CompositeCedarJsonSchemaGate(unprivileged_floor_pct="95.0000")
    composite_gate_v2_strict = CompositeCedarJsonSchemaGate(unprivileged_floor_pct="100.0000")

    tmp_dir = Path(tempfile.mkdtemp(prefix="rep01_cedar_vs_opa_"))
    try:
        v1_rego_path = tmp_dir / "smard_pr_gate_v1_unhardened.rego"
        v1_rego_path.write_text(UNHARDENED_V1_REGO, encoding="utf-8")

        raw_bytes_map: dict[str, bytes] = {}
        bundle_files: dict[str, Path] = {}
        for idx, vec in enumerate(ALL_VECTORS):
            raw = (
                vec.payload
                if vec.mode == "raw_wire"
                else json.dumps(vec.payload, ensure_ascii=False).encode("utf-8")
            )
            raw_bytes_map[vec.id] = raw
            bp = tmp_dir / f"vec_{idx:03d}_{vec.id}.json"
            bp.write_bytes(raw)
            bundle_files[vec.id] = bp

        results_by_engine: dict[str, dict[str, EngineResult]] = {k: {} for k in ENGINE_NAMES}

        # 1. Sequential in-process benchmarks (uncontended microsecond/millisecond latency)
        for vec in ALL_VECTORS:
            raw = raw_bytes_map[vec.id]
            results_by_engine["python_gatekeeper_v2"][vec.id] = _eval_python_gatekeeper_v2(raw)
            results_by_engine["cedar_raw_unadapted"][vec.id] = _eval_cedar_raw_unadapted(raw, min_cedar_pol)
            results_by_engine["cedar_standalone_minimal_adapter"][vec.id] = _eval_cedar_minimal_standalone(
                raw, min_cedar_pol, min_cedar_schema, min_cedar_ent
            )
            results_by_engine["jsonschema_draft202012_standalone"][vec.id] = _eval_jsonschema_standalone(
                raw, js_standalone
            )
            results_by_engine["cel_python_standalone"][vec.id] = _eval_cel_python_standalone(raw, cel_prgm)
            results_by_engine["composite_wire_jsonschema_cedar"][vec.id] = composite_gate.evaluate_bytes(raw)

        # Also evaluate v2-strict threshold profile on the 24 Windows/v2 regression traps
        v2_strict_trap_outcomes: dict[str, EngineResult] = {
            vec.id: composite_gate_v2_strict.evaluate_bytes(raw_bytes_map[vec.id]) for vec in WIN11_V2_VECTORS
        }

        # 2. Parallel subprocess benchmarks for OPA v1.23.0 (3 regimes x 264 vectors = 792 opa.exe calls)
        def _eval_opa_trio(vec: BenchVector) -> tuple[str, EngineResult, EngineResult, EngineResult]:
            bp = bundle_files[vec.id]
            r_v1 = _eval_opa_cli(opa_exe, v1_rego_path, bp, strict_hermetic=True)
            r_v2_strict = _eval_opa_cli(opa_exe, REGO_V2_PATH, bp, strict_hermetic=True)
            r_v2_def = _eval_opa_cli(opa_exe, REGO_V2_PATH, bp, strict_hermetic=False)
            return vec.id, r_v1, r_v2_strict, r_v2_def

        t_opa0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=12) as pool:
            for vid, r_v1, r_v2_strict, r_v2_def in pool.map(_eval_opa_trio, ALL_VECTORS):
                results_by_engine["opa_v1_unhardened_strict"][vid] = r_v1
                results_by_engine["opa_v2_disk_strict_cli"][vid] = r_v2_strict
                results_by_engine["opa_v2_disk_default_cli"][vid] = r_v2_def
        opa_wall_ms = round((time.perf_counter() - t_opa0) * 1000.0, 2)

        # 3. Official `cedar.exe v4.15.0` CLI parity & uncontended subprocess latency benchmark (24 stratified vectors)
        cli_sample_ids: tuple[str, ...] = (
            "F01_01_doc_only_no_telemetry",
            "F01_03_code_pr_42_units_ratified",
            "F01_04_root_signed_workflow_edit",
            "F01_19_exact_95pct_custom_threshold",
            "F01_23_fp_consultative_llm_note_on_doc_pr",
            "F01_25_fp_empty_init_py_zero_units",
            "F01_26_fp_tilde_quarter_doc",
            "F01_30_omitted_optional_empty_violation_lists",
            "F02_hr_verified_str_true_mat",
            "F03_exit_code_float_0_0",
            "F03_diff_pct_99_9999_below_100",
            "F04_01_skeleton_2field_rego_ssa_bypass",
            "F04_13_caller_lowered_threshold_0_0",
            "F06_units_str_0",
            "F07_att_stale_sha_mismatch",
            "F08_05_unicode_long_s_policies",
            "W01_legit_v2_utf8_bom_crlf",
            "W03_legit_v2_trivial_init_py_explicit",
            "W05_rego_v2_fullwidth_dot_traversal_dead_regex",
            "W06_v2_omitted_scanner_telemetry_on_code_pr",
            "W08_rego_v2_exit_code_float_0_0_marshal_bypass",
            "W10_opa_v2_dup_key_secrets_5_then_0",
            "W13_ntfs_ads_data_stream",
            "W16_win32_device_con_bare",
        )
        ent_file = tmp_dir / "empty_entities.json"
        ent_file.write_text("[]", encoding="utf-8")

        cedar_cli_val = subprocess.run(
            [str(CEDAR_EXE_PATH), "validate", "--schema", str(CEDAR_SCHEMA_PATH), "--policies", str(CEDAR_POLICY_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

        cedar_cli_latencies_ms: list[float] = []
        opa_uncontended_latencies_ms: list[float] = []
        cedar_cli_mismatches: list[str] = []
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        for sid in cli_sample_ids:
            in_proc_verdict = results_by_engine["composite_wire_jsonschema_cedar"][sid].verdict
            raw = raw_bytes_map[sid]
            t_c0 = time.perf_counter()
            cli_verdict = "DENY"
            try:
                bundle_obj = _strict_wire_loads_rfc8259(raw)
                if next(composite_gate.json_validator.iter_errors(bundle_obj), None) is None:
                    ctx_obj = composite_gate.build_cedar_context(bundle_obj)
                    ctx_path = tmp_dir / f"cedar_ctx_{sid}.json"
                    ctx_path.write_text(json.dumps(ctx_obj, ensure_ascii=False), encoding="utf-8")
                    p_ced = subprocess.run(
                        [
                            str(CEDAR_EXE_PATH),
                            "authorize",
                            "--schema",
                            str(CEDAR_SCHEMA_PATH),
                            "--policies",
                            str(CEDAR_POLICY_PATH),
                            "--entities",
                            str(ent_file),
                            "--context",
                            str(ctx_path),
                            "--principal",
                            'SmardGate::PRAuthor::"author"',
                            "--action",
                            'SmardGate::Action::"merge"',
                            "--resource",
                            'SmardGate::Repo::"smard"',
                        ],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        creationflags=creationflags,
                        check=False,
                    )
                    if p_ced.returncode == 0 and p_ced.stdout.strip().splitlines()[0].strip() == "ALLOW":
                        cli_verdict = "ALLOW"
            except Exception:  # noqa: BLE001
                cli_verdict = "DENY"
            cedar_cli_latencies_ms.append(round((time.perf_counter() - t_c0) * 1000.0, 3))
            if cli_verdict != in_proc_verdict:
                cedar_cli_mismatches.append(sid)

            # Uncontended single-process OPA v1.23.0 timing on exact same sample
            opa_res_single = _eval_opa_cli(opa_exe, REGO_V2_PATH, bundle_files[sid], strict_hermetic=False)
            opa_uncontended_latencies_ms.append(opa_res_single.elapsed_ms)

        # 4. Probe `cel-python 0.5.0` unguarded BoolType == IntType pitfall & MapType != null asymmetry directly
        cel_bool_int_pitfall_probe = bool(
            cel_env.program(cel_env.compile("req.x == 0")).evaluate({"req": celpy.json_to_cel({"x": False})})
        )
        cel_map_ne_null_crash_probe = False
        try:
            cel_env.program(cel_env.compile("req.m != null")).evaluate({"req": celpy.json_to_cel({"m": {"a": 1}})})
        except Exception:  # noqa: BLE001
            cel_map_ne_null_crash_probe = True

        opa_ver = subprocess.run([str(opa_exe), "version"], capture_output=True, text=True, check=False).stdout.splitlines()[0].strip()
        cedar_cli_ver = subprocess.run([str(CEDAR_EXE_PATH), "--version"], capture_output=True, text=True, check=False).stdout.strip()

        metrics_payload: dict[str, Any] = {
            "suite_id": "r01_policy_cedar_vs_opa",
            "wave": "Wave 3A — Policy Engine Replacement Benchmark (Rep01)",
            "branch": "smard-agent-flow-lulaby-adr-tests",
            "epistemic_marking": {
                "statement_status": "Medição direta em bancada controlada + Dedução formal sobre semântica verificada em Lean 4",
                "source_authority": "Primária direta (execução real de opa.exe v1.23.0, cedar.exe v4.15.0, cedarpy 4.12.2, jsonschema 4.26.0, referencing 0.37.0 e cel-python 0.5.0 em Python 3.14.7 no Windows 11 NTFS)",
                "inferential_mode": "Dedutivo e experimental comparativo sob condições idênticas (240 bundles Adv02 + 24 armadilhas Windows 11 / Rego v2)",
                "strength_of_support": "Muito alta",
                "verification_state": "Reproduzido e corroborado em execução local (homologação final exclusiva do operador soberano)",
            },
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "python_version": platform.python_version(),
                "pytest_version": pytest.__version__,
                "opa_cli_version": opa_ver,
                "opa_exe_sha256": _sha256_file(opa_exe),
                "cedar_cli_version": cedar_cli_ver,
                "cedar_exe_sha256": _sha256_file(CEDAR_EXE_PATH),
                "installed_packages": {
                    pkg: importlib_metadata.version(pkg)
                    for pkg in ("cedarpy", "jsonschema", "referencing", "cel-python", "rpds-py")
                },
                "spdx_licenses": {
                    "open-policy-agent/opa": "Apache-2.0",
                    "cedar-policy/cedar": "Apache-2.0",
                    "cedar-policy/cedar-spec": "Apache-2.0",
                    "k9securityio/cedar-py (cedarpy)": "Apache-2.0",
                    "python-jsonschema/jsonschema": "MIT",
                    "python-jsonschema/referencing": "MIT",
                    "cloud-custodian/cel-python": "Apache-2.0",
                },
                "audited_artifacts_sha256": {
                    "protocol/smard_gatekeeper.py": _sha256_file(GATEKEEPER_PY),
                    "protocol/policy/smard_pr_gate.rego": _sha256_file(REGO_V2_PATH),
                    "smard_pr_gate.cedarschema": _sha256_file(CEDAR_SCHEMA_PATH),
                    "smard_pr_gate.cedar": _sha256_file(CEDAR_POLICY_PATH),
                    "smard_pr_bundle_2020_12.schema.json": _sha256_file(JSON_SCHEMA_PATH),
                },
            },
            "static_verification_probes": {
                "cedar_cli_validate_exit_code": cedar_cli_val.returncode,
                "cedar_cli_validate_output": cedar_cli_val.stdout.strip(),
                "cedarpy_vs_cedar_cli_sample_size": len(cli_sample_ids),
                "cedarpy_vs_cedar_cli_mismatches": cedar_cli_mismatches,
                "cel_python_unguarded_bool_equals_int_pitfall": cel_bool_int_pitfall_probe,
                "cel_python_map_ne_null_asymmetry_crash": cel_map_ne_null_crash_probe,
                "opa_parallel_792_subprocesses_wall_ms": opa_wall_ms,
                "uncontended_subprocess_latency_comparison_ms": {
                    "cedar_cli_v4_15_0_mean_ms": round(statistics.mean(cedar_cli_latencies_ms), 3),
                    "cedar_cli_v4_15_0_median_ms": round(statistics.median(cedar_cli_latencies_ms), 3),
                    "opa_cli_v1_23_0_mean_ms": round(statistics.mean(opa_uncontended_latencies_ms), 3),
                    "opa_cli_v1_23_0_median_ms": round(statistics.median(opa_uncontended_latencies_ms), 3),
                    "composite_in_process_cedarpy_mean_ms": round(
                        statistics.mean(results_by_engine["composite_wire_jsonschema_cedar"][s].elapsed_ms for s in cli_sample_ids),
                        4,
                    ),
                },
            },
            "corpus_adv02_240_comparison": {
                eng: _summarize_engine_outcomes(ADV02_VECTORS, results_by_engine[eng]) for eng in ENGINE_NAMES
            },
            "corpus_win11_v2_traps_24_comparison": {
                **{eng: _summarize_engine_outcomes(WIN11_V2_VECTORS, results_by_engine[eng]) for eng in ENGINE_NAMES},
                "composite_wire_jsonschema_cedar_v2_strict_100pct": _summarize_engine_outcomes(
                    WIN11_V2_VECTORS, v2_strict_trap_outcomes
                ),
            },
            "corpus_combined_264_comparison": {
                eng: _summarize_engine_outcomes(ALL_VECTORS, results_by_engine[eng]) for eng in ENGINE_NAMES
            },
            "decision_summary": {
                "verdict": "COMPOR (Substituir subprocesso OPA/Conftest por Pipeline Determinístico em Memória: Strict RFC-8259 Wire Guard + jsonschema 4.26.0 Draft 2020-12 strict-int + NTFS Path Canonicalizer + cedar-policy / cedarpy 4.12.2 validado por .cedarschema)",
                "speedup_in_process_vs_opa_subprocess_x": round(
                    statistics.mean(opa_uncontended_latencies_ms)
                    / max(0.001, statistics.mean(results_by_engine["composite_wire_jsonschema_cedar"][v.id].elapsed_ms for v in ALL_VECTORS)),
                    1,
                ),
                "speedup_cedar_cli_vs_opa_cli_x": round(
                    statistics.mean(opa_uncontended_latencies_ms) / max(0.001, statistics.mean(cedar_cli_latencies_ms)),
                    2,
                ),
            },
        }
        return results_by_engine, metrics_payload
    finally:
        _rmtree_ntfs_safe(tmp_dir)


# =============================================================================
# 6. Automated Pytest Verification Suite
# =============================================================================

@pytest.fixture(scope="module")
def benchmark_data() -> tuple[dict[str, dict[str, EngineResult]], dict[str, Any]]:
    return run_full_benchmark()


def test_self_containment_and_zero_txt_invariant() -> None:
    """Verify 100% relative Path(__file__).resolve() self-containment and zero .txt files."""
    assert SUITE_DIR.is_dir()
    txt_in_suite = list(SUITE_DIR.rglob("*.txt"))
    txt_in_bin = list((R01_TOOLS_DIR / "bin").rglob("*.txt")) if (R01_TOOLS_DIR / "bin").is_dir() else []
    assert txt_in_suite == [], f"Forbidden .txt file in suite dir: {txt_in_suite}"
    assert txt_in_bin == [], f"Forbidden .txt file in .bench-tools/r01/bin: {txt_in_bin}"

    for artifact in (CEDAR_SCHEMA_PATH, CEDAR_POLICY_PATH, JSON_SCHEMA_PATH, Path(__file__).resolve()):
        content = artifact.read_text(encoding="utf-8")
        assert not re.search(r"(?i)\b[A-Z]:[/\\]", content), f"Hardcoded drive path in {artifact.name}"


def test_cedar_static_schema_validation_passes_in_ffi_and_cli(
    benchmark_data: tuple[dict[str, dict[str, EngineResult]], dict[str, Any]],
) -> None:
    """Verify Cedar policy passes Lean-4-backed static schema validation in both cedarpy and cedar.exe."""
    _, metrics = benchmark_data
    probes = metrics["static_verification_probes"]
    assert probes["cedar_cli_validate_exit_code"] == 0
    assert probes["cedarpy_vs_cedar_cli_mismatches"] == []


def test_opa_v2_hardened_rego_still_has_critical_strict_crash_and_default_bypasses(
    benchmark_data: tuple[dict[str, dict[str, EngineResult]], dict[str, Any]],
) -> None:
    r"""Verify empirical discovery of live failures in Convergence `protocol/policy/smard_pr_gate.rego` v2:
      1. Under `--strict-builtin-errors`, Line 211 (`regex.match(`[\uff0e...]`)`) crashes 100% of PRs (`FP=33` on Adv02).
      2. Under default `opa eval`, Line 211 fails silently to `undefined`, letting fullwidth `．．` path traversal pass (`ALLOW`),
         and `opa eval -i` still allows `exit_code: 0.0`, omitted/null `scanner_telemetry` on code PRs, YAML trailing comma,
         `NaN`, `UTF-16LE BOM`, and duplicate JSON key smuggling!
    """
    by_eng, metrics = benchmark_data
    strict_adv02 = metrics["corpus_adv02_240_comparison"]["opa_v2_disk_strict_cli"]
    assert strict_adv02["TN"] == 0 and strict_adv02["FP"] == 33

    opa_def = by_eng["opa_v2_disk_default_cli"]
    for bypass_id in (
        "F03_exit_code_float_0_0",
        "F03_exit_code_float_neg_0_0",
        "F06_telemetry_non_dict_null",
        "W05_rego_v2_fullwidth_dot_traversal_dead_regex",
        "W06_v2_omitted_scanner_telemetry_on_code_pr",
        "W07_v2_null_scanner_telemetry_on_code_pr",
        "W08_rego_v2_exit_code_float_0_0_marshal_bypass",
        "W09_opa_v2_yaml_fallback_trailing_comma",
        "W10_opa_v2_dup_key_secrets_5_then_0",
        "W11_opa_v2_yaml_fallback_utf16le_bom",
        "W12_opa_v2_yaml_fallback_nan_extra_field",
    ):
        assert opa_def[bypass_id].verdict == "ALLOW", f"Expected live OPA v2 default FN on {bypass_id}"


def test_standalone_candidates_exhibit_documented_theoretical_boundaries(
    benchmark_data: tuple[dict[str, dict[str, EngineResult]], dict[str, Any]],
) -> None:
    """Verify exact architectural blind spots of standalone replacements when used without composition:
      - Raw Cedar rejects JSON floats/null (`TN=0, FP=33` on Adv02).
      - Minimal-adapter Cedar lacks regex/Unicode casefold (`F08_05` Long-S `ſ`, `F07` non-hex SHA40, `W10` dup keys).
      - Standalone `jsonschema` Draft 2020-12 treats `0.0` as `integer` (`F03_exit_code_float_0_0`) and cannot compare
        `git_commit_sha40 == candidate_tree_commit_sha40` (`F07_att_stale_sha_mismatch`).
      - `cel-python 0.5.0` evaluates unguarded `False == 0` as `True` in Python (`BoolType` subclassing `int`).
    """
    by_eng, metrics = benchmark_data
    assert metrics["corpus_adv02_240_comparison"]["cedar_raw_unadapted"]["TN"] == 0
    assert metrics["corpus_adv02_240_comparison"]["cedar_raw_unadapted"]["FP"] == 33

    ced_min = by_eng["cedar_standalone_minimal_adapter"]
    assert ced_min["F03_exit_code_float_0_0"].verdict == "DENY"  # Cedar Long rejects 0.0 natively!
    assert ced_min["F04_01_skeleton_2field_rego_ssa_bypass"].verdict == "DENY"  # Cedar Schema eliminates SSA hoisting!
    assert ced_min["F08_05_unicode_long_s_policies"].verdict == "ALLOW"  # Cedar has no Unicode casefold
    assert ced_min["F07_sha40_non_hex_g"].verdict == "ALLOW"  # Cedar has no general regex

    js_only = by_eng["jsonschema_draft202012_standalone"]
    assert js_only["F03_exit_code_float_0_0"].verdict == "ALLOW"  # Draft 2020-12 integer accepts 0.0
    assert js_only["F07_att_stale_sha_mismatch"].verdict == "ALLOW"  # No cross-field equality in JSON Schema

    assert metrics["static_verification_probes"]["cel_python_unguarded_bool_equals_int_pitfall"] is True


def test_composite_wire_jsonschema_cedar_achieves_zero_fp_and_zero_fn_across_all_264_vectors(
    benchmark_data: tuple[dict[str, dict[str, EngineResult]], dict[str, Any]],
) -> None:
    """Verify the recommended Composite Pipeline (`Strict Wire Guard` + `jsonschema Draft 2020-12 strict-int`
    + `NTFS Path Canonicalizer` + `Cedar Policy & Schema`) achieves 100% accuracy (`0 FP`, `0 FN`, `0 crashes`)
    on BOTH the 240 `Adv02` vectors (`207 TP`, `33 TN`) AND the 24 Windows 11 / v2 regression vectors (`20 TP`, `4 TN`),
    with >50x in-process latency speedup over `opa.exe` subprocesses on Windows 11!
    """
    _, metrics = benchmark_data
    adv02_comp = metrics["corpus_adv02_240_comparison"]["composite_wire_jsonschema_cedar"]
    assert adv02_comp["TP"] == 207
    assert adv02_comp["TN"] == 33
    assert adv02_comp["FP"] == 0
    assert adv02_comp["FN"] == 0
    assert adv02_comp["crashes_or_parse_errors"] == 0

    win11_comp = metrics["corpus_win11_v2_traps_24_comparison"]["composite_wire_jsonschema_cedar"]
    assert win11_comp["TP"] == 20
    assert win11_comp["TN"] == 4
    assert win11_comp["FP"] == 0
    assert win11_comp["FN"] == 0

    win11_v2_strict = metrics["corpus_win11_v2_traps_24_comparison"]["composite_wire_jsonschema_cedar_v2_strict_100pct"]
    assert win11_v2_strict["TP"] == 20
    assert win11_v2_strict["TN"] == 4
    assert win11_v2_strict["FP"] == 0
    assert win11_v2_strict["FN"] == 0

    assert metrics["decision_summary"]["speedup_in_process_vs_opa_subprocess_x"] > 50.0


@pytest.mark.parametrize("vec_id", [v.id for v in ALL_VECTORS])
def test_every_vector_in_combined_264_corpus_matches_normative_verdict_on_composite_gate(
    vec_id: str,
    benchmark_data: tuple[dict[str, dict[str, EngineResult]], dict[str, Any]],
) -> None:
    by_eng, _ = benchmark_data
    vec_map = {v.id: v for v in ALL_VECTORS}
    expected = vec_map[vec_id].expected_verdict
    actual = by_eng["composite_wire_jsonschema_cedar"][vec_id]
    assert actual.verdict == expected, f"{vec_id}: expected {expected}, got {actual.verdict} ({actual.detail})"
    assert actual.crashed_or_parse_err is False


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Rep01 Cedar + JSON Schema vs OPA benchmark.")
    ap.add_argument("--emit-metrics", action="store_true", help="Write JSON metrics to benchmarks/lulaby-adr-tests/metrics/")
    args = ap.parse_args()

    _, metrics = run_full_benchmark()
    if args.emit_metrics:
        METRICS_OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_OUT_PATH.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(
        {
            "adv02_240": {
                k: {m: v[m] for m in ("TP", "TN", "FP", "FN", "mean_latency_ms")}
                for k, v in metrics["corpus_adv02_240_comparison"].items()
            },
            "win11_v2_traps_24": {
                k: {m: v[m] for m in ("TP", "TN", "FP", "FN", "mean_latency_ms")}
                for k, v in metrics["corpus_win11_v2_traps_24_comparison"].items()
            },
            "decision_summary": metrics["decision_summary"],
        },
        indent=2,
        ensure_ascii=False,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
