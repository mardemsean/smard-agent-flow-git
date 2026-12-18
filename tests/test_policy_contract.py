"""
Single-Decision-Engine OPA v1.23.0, Self-Contained Draft 2020-12 Schema,
33-Builtin Hermetic Capabilities, and Rational Coverage Contract Suite (tests/test_policy_contract.py).
"""
from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys

import jsonschema
import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402


def _valid_rational_bundle() -> dict:
    return {
        "bundle_provenance": {
            "repository": "mardemsean/smard-agent-flow-git",
            "base_commit_sha40": "1" * 40,
            "candidate_commit_sha40": "2" * 40,
            "candidate_tree_sha40": "3" * 40,
            "policy_manifest_sha256": "4" * 64,
            "trusted_verifier_origin": "protected_base_branch",
            "builder_identity": "smard_trusted_ci_collector_v2",
        },
        "surface_collectors": {
            "python_ast_and_layers": {"status": "executed_clean", "reason": "python_ast_and_layer_scan_passed"},
            "untrusted_sinks": {"status": "executed_clean", "reason": "python_untrusted_sink_scan_passed"},
            "powershell_ast_and_lock": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "gha_workflows_and_actions": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "dependency_lockfiles_osv": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "contracts_openapi_ffi_schemas": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "doc_derivation_bridge": {"status": "not_applicable", "reason": "surface_not_present_or_modified"},
            "codeowners_governance": {"status": "executed_clean", "reason": "codeowners_ownership_verified"},
            "worktree_self_containment": {"status": "executed_clean", "reason": "candidate_tree_self_contained"},
            "trojan_unicode": {"status": "executed_clean", "reason": "candidate_tree_unicode_clean"},
            "secrets_hygiene": {"status": "executed_clean", "reason": "candidate_tree_secrets_clean"},
        },
        "requires_ratification": True,
        "human_ratification": {
            "verified": True,
            "signer_role": "operator_sovereign",
            "signature_fingerprint_sha256": "5" * 64,
            "signed_manifest_sha256": "6" * 64,
        },
        "llm_review": {"verdict": "Advisory note only", "treated_as_approval": False},
        "changed_files": ["src/domain/service.py", "tests/test_service.py"],
        "scanner_telemetry": {
            "enumerated_files": 12,
            "analyzed_files": 12,
            "expected_code_targets": 2,
            "analyzed_code_units": 2,
            "all_changed_code_files_trivial_init": False,
        },
        "scanner_errors": [],
        "root_policy_key_signed": False,
        "candidate_tree_commit_sha40": "2" * 40,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": "2" * 40,
            "tree_sha40": "3" * 40,
            "exit_code": 0,
            "envelope_sha256": "7" * 64,
        },
        "diff_coverage": {
            "covered_executable_lines": 18,
            "executable_lines_modified": 18,
        },
        "policy_thresholds": {
            "min_diff_coverage_bps": 10000,
        },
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


def test_schema_is_100pct_self_contained_with_naked_draft202012_validator() -> None:
    schema_path = PROTOCOL_DIR / "policy/smard_pr_bundle_2020_12.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    # Must validate under naked Draft202012Validator with ZERO custom registry (closes F04-A Unresolvable!)
    validator = jsonschema.Draft202012Validator(schema)
    errors = list(validator.iter_errors(_valid_rational_bundle()))
    assert errors == []


def test_integer_float_bool_and_safe_int_bounds_matrix() -> None:
    schema_path = PROTOCOL_DIR / "policy/smard_pr_bundle_2020_12.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    naked_validator = jsonschema.Draft202012Validator(schema)
    strict_validator = gk.build_strict_schema_validator(schema_path)
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None

    # 1. Naked Draft202012Validator rejects bool and >2^53-1 / 64-bit overflow via explicit $defs minimum/maximum
    for out_of_range_or_bool in (True, False, 9007199254740992, 9007199254740993, 9223372036854775808, -9223372036854775809):
        b_bad = copy.deepcopy(_valid_rational_bundle())
        b_bad["test_attestation"]["exit_code"] = out_of_range_or_bool
        assert naked_validator.is_valid(b_bad) is False, f"Naked validator accepted {out_of_range_or_bool!r}"
        assert strict_validator.is_valid(b_bad) is False, f"Strict validator accepted {out_of_range_or_bool!r}"

    # 2. StrictValidatorCls (`type(x) is int`) ALSO rejects in-memory floats (`1.0`, `0.0`, `100000.0`)
    for float_val in (0.0, 1.0, 100000.0):
        b_flt = copy.deepcopy(_valid_rational_bundle())
        b_flt["test_attestation"]["exit_code"] = float_val
        assert strict_validator.is_valid(b_flt) is False, f"Strict validator accepted float {float_val!r}"

    # 3. Positive control: strict int `0` and `1` pass schema validation
    for ok_int in (0, 1):
        b_int = copy.deepcopy(_valid_rational_bundle())
        b_int["test_attestation"]["exit_code"] = ok_int
        assert naked_validator.is_valid(b_int) is True
        assert strict_validator.is_valid(b_int) is True

    # 4. Full wire pipeline (`strict_loads_json_bytes` + `StrictValidatorCls` + `OPA`) rejects all non-int / overflow tokens
    base_json = json.dumps(_valid_rational_bundle())
    for raw_lit in ("0.0", "1.0", "100000.0", "1e2", "true", "false", "9007199254740992", "9007199254740993", "9223372036854775808", "-9223372036854775809"):
        mutated_wire = base_json.replace('"exit_code": 0', f'"exit_code": {raw_lit}').encode("utf-8")
        rc, errs = gk.verify_bundle_with_opa(mutated_wire, opa_bin=opa_bin)
        assert rc == 1 and len(errs) >= 1, f"Wire pipeline accepted {raw_lit}"


def test_33_builtin_capabilities_blocks_host_timezone_and_nondeterministic_builtins(tmp_path: pathlib.Path) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None
    caps_path = PROTOCOL_DIR / "policy/capabilities.hermetic.json"
    rego_path = PROTOCOL_DIR / "policy/smard_pr_gate.rego"
    caps_obj = json.loads(caps_path.read_text(encoding="utf-8"))
    assert len(caps_obj["builtins"]) == 33

    # Policy compiles cleanly under strict mode + 33-builtin capabilities
    p_ok = subprocess.run(
        [str(opa_bin), "check", "--strict", "--capabilities", str(caps_path), str(rego_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stderr

    # Host-timezone leak `time.clock([0, "Local"])` and `rand.intn` MUST fail compilation!
    for forbidden_expr in ('time.clock([0, "Local"])', 'rand.intn("x", 10)'):
        bad_rego = tmp_path / "bad.rego"
        bad_rego.write_text(f"package t\nimport rego.v1\nx := {forbidden_expr}\n", encoding="utf-8")
        p_bad = subprocess.run(
            [str(opa_bin), "check", "--strict", "--capabilities", str(caps_path), str(bad_rego)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_bad.returncode != 0, f"Expected capability rejection for {forbidden_expr}"


def test_rational_coverage_wire_floats_trailing_slashes_and_unicode_collisions_closed() -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None

    # Positive control (including NFC accented & year-tilde doc)
    b_ok = _valid_rational_bundle()
    b_ok["changed_files"] = ["src/domain/service.py", "docs/caf\u00e9_q1~2026.md"]
    rc_ok, errs_ok = gk.verify_bundle_with_opa(json.dumps(b_ok).encode("utf-8"), opa_bin=opa_bin)
    assert rc_ok == 0 and errs_ok == []

    # 1. Float token in wire JSON (e.g. legacy percent or 1.0) -> DENY at Stage 1
    rc_flt, errs_flt = gk.verify_bundle_with_opa(b'{"x": 99.999999999999999999999}', opa_bin=opa_bin)
    assert rc_flt == 1 and any("ERR_FLOAT_TOKEN_FORBIDDEN" in e for e in errs_flt)

    # 2. Exact rational 1-in-a-billion uncovered line (`999,999,999 / 1,000,000,000` at `10000 bps`) -> DENY!
    b_cov = copy.deepcopy(_valid_rational_bundle())
    b_cov["diff_coverage"] = {"covered_executable_lines": 999_999_999, "executable_lines_modified": 1_000_000_000}
    rc_cov, errs_cov = gk.verify_bundle_with_opa(json.dumps(b_cov).encode("utf-8"), opa_bin=opa_bin)
    assert rc_cov == 1 and any("ERR_DIFF_COVERAGE_BELOW_THRESHOLD" in e for e in errs_cov)

    # 3. Trailing slash `"docs/"` and backslash `"docs\\"` -> DENY in OPA!
    for bad_path in (
        "docs/",
        "docs\\",
        "docs/re\u061cader.md",  # U+061C Arabic Letter Mark
        "docs/cafe\u0301.md",    # Decomposed NFD
        "\uff23\uff2f\uff24\uff25\uff2f\uff37\uff2e\uff25\uff32\uff33",  # Fullwidth CODEOWNERS
        "docs/\U000e0000tag.md",  # U+E0000 tag block start
    ):
        b_p = copy.deepcopy(_valid_rational_bundle())
        b_p["changed_files"] = ["src/domain/service.py", bad_path]
        rc_p, errs_p = gk.verify_bundle_with_opa(json.dumps(b_p).encode("utf-8"), opa_bin=opa_bin)
        assert rc_p == 1, f"Expected DENY for {bad_path!r}, got ALLOW"

    # 4. Colliding NTFS case paths (`Notes.md` + `notes.md` and Greek `AΣ.md` + `aσ.md`) -> DENY!
    for pair in (["docs/Notes.md", "docs/notes.md"], ["docs/A\u03a3.md", "docs/a\u03c3.md"]):
        b_col = copy.deepcopy(_valid_rational_bundle())
        b_col["changed_files"] = ["src/domain/service.py", *pair]
        rc_col, errs_col = gk.verify_bundle_with_opa(json.dumps(b_col).encode("utf-8"), opa_bin=opa_bin)
        assert rc_col == 1 and any("ERR_COLLIDING_CHANGED_PATHS" in e for e in errs_col)

    # 5. Missing mandatory violation array (`layer_violations`) or extra unknown root key -> DENY!
    b_miss = copy.deepcopy(_valid_rational_bundle())
    del b_miss["layer_violations"]
    rc_m, errs_m = gk.verify_bundle_with_opa(json.dumps(b_miss).encode("utf-8"), opa_bin=opa_bin)
    assert rc_m == 1 and any("layer_violations" in e for e in errs_m)

    # 6. Scanner error propagation (`scanner_errors: ["osv_rc_127"]`) -> DENY!
    b_se = copy.deepcopy(_valid_rational_bundle())
    b_se["scanner_errors"] = ["package-lock.json:osv_rc_127:corrupt"]
    rc_se, errs_se = gk.verify_bundle_with_opa(json.dumps(b_se).encode("utf-8"), opa_bin=opa_bin)
    assert rc_se == 1 and any("ERR_SCANNER_EXECUTION_OR_INCOMPLETE" in e for e in errs_se)


@pytest.mark.parametrize(
    "prot_path",
    [
        ".gitattributes",
        "src/.gitattributes",
        "protocol/policy/capabilities.hermetic.json",
        "src/audit-marker.cedar",
        "src/audit-marker.cedarschema",
        ".github/CODEOWNERS",
        "RULES.md",
    ],
)
def test_protected_governance_paths_blocked_without_root_key(prot_path: str) -> None:
    opa_bin = gk.resolve_opa_binary()
    assert opa_bin is not None
    b = _valid_rational_bundle()
    b["changed_files"] = ["src/domain/service.py", prot_path]
    b["root_policy_key_signed"] = False
    rc, errs = gk.verify_bundle_with_opa(json.dumps(b).encode("utf-8"), opa_bin=opa_bin)
    assert rc == 1
    assert any("ERR_PROTECTED_POLICY_PATH" in e for e in errs)
