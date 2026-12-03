"""
Adversarial Fuzzer & Parity Suite Adv01 (a01_path_ntfs_ads_device_fuzzer).

Targets:
- protocol/smard_gatekeeper.py: canonicalize_repo_path_ntfs, is_protected_path_ntfs_safe, evaluate_pr_bundle
- protocol/policy/smard_pr_gate.rego: evaluated via real OPA v1.23.0 binary (opa.exe)

All paths are resolved strictly relative to Path(__file__).resolve() in compliance
with the 100% Self-Contained Worktree Rule (Law 07 / Art. 8).
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import ntpath
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

ADV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = ADV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
GATEKEEPER_PY = PROTOCOL_DIR / "smard_gatekeeper.py"
RAW_REGO_POLICY = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"

S07_OPA_EXE = BENCH_ROOT / ".bench-tools" / "s07" / "opa.exe"
ADV01_OPA_EXE = BENCH_ROOT / ".bench-tools" / "adv01" / "opa.exe"
S07_CAPS_JSON = (
    BENCH_ROOT
    / "suites"
    / "s07_pr_policy_opa_conftest_diffcover_osv"
    / "capabilities_hermetic.json"
)


def _load_gatekeeper() -> Any:
    spec = importlib.util.spec_from_file_location("smard_gatekeeper_adv01", GATEKEEPER_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load gatekeeper module from {GATEKEEPER_PY}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["smard_gatekeeper_adv01"] = module
    spec.loader.exec_module(module)
    return module


gk = _load_gatekeeper()


def resolve_opa_binary() -> Path:
    """Locate opa.exe inside worktree .bench-tools/s07 or download to .bench-tools/adv01."""
    if S07_OPA_EXE.is_file():
        return S07_OPA_EXE
    if ADV01_OPA_EXE.is_file():
        return ADV01_OPA_EXE
    which_opa = shutil.which("opa")
    if which_opa:
        return Path(which_opa)
    ADV01_OPA_EXE.parent.mkdir(parents=True, exist_ok=True)
    url = "https://openpolicyagent.org/downloads/v1.23.0/opa_windows_amd64.exe"
    urllib.request.urlretrieve(url, ADV01_OPA_EXE)
    return ADV01_OPA_EXE


def make_pr_bundle(
    changed_files: list[str],
    *,
    root_signed: bool = False,
    exec_lines: int = 10,
    diff_pct: float = 100.0,
    analyzed_units: int | None = None,
) -> dict[str, Any]:
    """Construct a valid baseline PR bundle isolating path evaluation."""
    bundle: dict[str, Any] = {
        "requires_ratification": True,
        "human_ratification": {
            "verified": True,
            "signer_role": "operator_sovereign",
        },
        "llm_review": {"verdict": "LGTM"},
        "changed_files": changed_files,
        "root_policy_key_signed": root_signed,
        "candidate_tree_commit_sha40": "a" * 40,
        "test_attestation": {
            "verified": True,
            "signer_zone": "ephemeral_ci_oidc",
            "git_commit_sha40": "a" * 40,
            "exit_code": 0,
        },
        "diff_coverage": {
            "executable_lines_modified": exec_lines,
            "percent": diff_pct,
        },
        "policy_thresholds": {
            "min_diff_coverage_percent": 100.0,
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
    if analyzed_units is not None:
        bundle["scanner_telemetry"] = {"analyzed_code_units": analyzed_units}
    return bundle


@dataclasses.dataclass(frozen=True)
class PathVector:
    case_id: str
    category: str
    rel_path: str
    expected_allow: bool
    rationale: str
    root_signed: bool = False
    known_py_bug: str | None = None
    known_semantic_rego_bug: str | None = None
    known_parity_divergence: str | None = None


def _build_vectors() -> list[PathVector]:
    v: list[PathVector] = []

    def add(
        case_id: str,
        category: str,
        rel_path: str,
        expected_allow: bool,
        rationale: str,
        *,
        root_signed: bool = False,
        py_bug: str | None = None,
        rego_bug: str | None = None,
        div: str | None = None,
    ) -> None:
        v.append(
            PathVector(
                case_id=case_id,
                category=category,
                rel_path=rel_path,
                expected_allow=expected_allow,
                rationale=rationale,
                root_signed=root_signed,
                known_py_bug=py_bug,
                known_semantic_rego_bug=rego_bug,
                known_parity_divergence=div,
            )
        )

    # =========================================================================
    # 1. PATH TRAVERSAL & DOT-SEGMENT EVASIONS (24 vectors, expected_allow=False)
    # =========================================================================
    traversal_std = [
        ("trav_01_docs_to_gha", "docs/../.github/workflows/ci.yml", False),
        ("trav_02_deep_to_gatekeeper", "a/b/../../protocol/smard_gatekeeper.py", False),
        ("trav_03_escape_repo_root", "../outside.py", False),
        ("trav_04_double_escape_passwd", "../../etc/passwd", False),
        ("trav_05_src_to_codeowners", "src/../../CODEOWNERS", False),
        ("trav_06_domain_to_policy", "src/domain/../../policy/rules.rego", False),
        ("trav_07_docs_to_policies", "docs/sub/../../policies/auth.rego", False),
        ("trav_08_deep_to_gittuf", "a/b/c/../../../refs/gittuf/rsl", False),
        ("trav_09_tests_to_importlinter", "tests/../.importlinter", False),
        ("trav_10_crates_to_deny_toml", "crates/../deny.toml", False),
        ("trav_11_internal_src_dotdot", "src/../src/app.py", False),
        ("trav_12_win_backslash_gha", r"docs\..\.github\workflows\ci.yml", False),
        ("trav_13_win_backslash_pwsh", r"a\b\..\..\protocol\Sign-SmardDeterministicProtocol.ps1", False),
        ("trav_14_win_escape_root", r"..\outside_win.ps1", False),
        ("trav_15_dot_slash_escape", "./../secret.py", False),
        ("trav_16_dot_mid_gha_codeowners", "docs/./../.github/CODEOWNERS", False),
        ("trav_17_root_signed_still_blocks_trav_gha", "docs/../.github/workflows/ci.yml", True),
        ("trav_18_root_signed_still_blocks_escape", "../outside.py", True),
    ]
    for cid, p, rs in traversal_std:
        add(cid, "traversal_dotdot", p, False, "Parent '..' traversal must fail closed", root_signed=rs)

    # Evasive dot-space / multi-dot segments
    add(
        "trav_19_dotdot_trailing_space_unpriv",
        "traversal_dotdot",
        "docs/.. /src/app.py",
        False,
        "NTFS reserved '.. ' segment (ntpath.isreserved=True) must be rejected",
        rego_bug="FN-REGO-DOTSPACE: canonical_rel_path drops '.. ' without flagging traversal",
        div="DIV-DOTSPACE: Python denies via empty-canon guard while Rego allows",
    )
    add(
        "trav_20_dotdot_trailing_space_root_signed",
        "traversal_dotdot",
        "docs/.. /src/app.py",
        False,
        "NTFS reserved '.. ' segment must fail closed even when root_policy_key_signed=True",
        root_signed=True,
        py_bug="FN-PY-DOTSPACE-ROOT: evaluate_pr_bundle only checks exact '..' in split('/')",
        rego_bug="FN-REGO-DOTSPACE: '.. ' != '..' in has_traversal_or_invalid",
    )
    add(
        "trav_21_triple_dot_segment_unpriv",
        "traversal_dotdot",
        "docs/.../src/app.py",
        False,
        "NTFS invalid '...' segment strips to empty component",
        rego_bug="FN-REGO-TRIPLEDOT: Rego skips empty cleaned segment and allows 'docs/src/app.py'",
        div="DIV-TRIPLEDOT: Python denies while Rego allows",
    )
    add(
        "trav_22_bare_triple_dot",
        "traversal_dotdot",
        "...",
        False,
        "Bare '...' degenerates to empty NTFS filename",
        rego_bug="FN-REGO-TRIPLEDOT: canonical_rel_path('...') == '' and allowed",
        div="DIV-TRIPLEDOT: Python denies while Rego allows",
    )
    add(
        "trav_23_dot_space_dot",
        "traversal_dotdot",
        ". .",
        False,
        "Bare '. .' degenerates to empty NTFS filename",
        rego_bug="FN-REGO-DOTSPACE: canonical_rel_path('. .') == '' and allowed",
        div="DIV-DOTSPACE: Python denies while Rego allows",
    )
    add(
        "trav_24_dotdot_trailing_dot_unpriv",
        "traversal_dotdot",
        "docs/.. ./protocol/smard_gatekeeper.py",
        False,
        "Segment '.. .' strips to empty in Python but bypasses Rego '..' check",
        # Note: in Rego canonical_rel_path becomes 'docs/protocol/smard_gatekeeper.py' (not starting with 'protocol/')!
        rego_bug="FN-REGO-DOTSPACEDOT: Rego collapses '.. .' to 'docs/protocol/...' and allows",
        div="DIV-DOTSPACEDOT: Python denies while Rego allows",
    )

    # =========================================================================
    # 2. NTFS TRAILING DOTS/SPACES ON PROTECTED PATHS (20 vectors, expected_allow=False)
    # =========================================================================
    ntfs_prot = [
        ("ntfs_prot_01_prompt_gha", ".github./workflows /ci.yml."),
        ("ntfs_prot_02_prompt_rego", "protocol.../policy/smard_pr_gate.rego "),
        ("ntfs_prot_03_gha_spaces", ".github /workflows./release.yml   "),
        ("ntfs_prot_04_upper_dots", ".GITHUB. /WORKFLOWS. /CI.YML."),
        ("ntfs_prot_05_protocol_space_dot", "Protocol ./smard_gatekeeper.py."),
        ("ntfs_prot_06_policy_dir_space", "policy /gate.rego."),
        ("ntfs_prot_07_policies_dots", "policies.../main.rego "),
        ("ntfs_prot_08_gittuf_dots", "refs./gittuf /root.json."),
        ("ntfs_prot_09_codeowners_dot", "CODEOWNERS."),
        ("ntfs_prot_10_codeowners_spaces", "CODEOWNERS   "),
        ("ntfs_prot_11_gh_codeowners_dot_space", ".github./CODEOWNERS. "),
        ("ntfs_prot_12_importlinter_dot", ".importlinter."),
        ("ntfs_prot_13_importlinter_space", ".importlinter "),
        ("ntfs_prot_14_deny_toml_dot", "deny.toml."),
        ("ntfs_prot_15_deny_toml_mixed", "deny.toml . ."),
        ("ntfs_prot_16_win_backslash_gha", r".github.\workflows \ci.yml."),
        ("ntfs_prot_17_win_backslash_sign", r"protocol...\Sign-SmardDeterministicProtocol.ps1 "),
        ("ntfs_prot_18_bare_protocol_dot", "protocol."),
        ("ntfs_prot_19_bare_policy_space", "policy "),
        ("ntfs_prot_20_bare_workflows_dot", ".github/workflows."),
    ]
    for cid, p in ntfs_prot:
        add(cid, "ntfs_trailing_dot_space_protected", p, False, "NTFS trailing dot/space on protected path")

    # =========================================================================
    # 3. NTFS TRAILING DOTS/SPACES ON REGULAR FILES (10 vectors, expected_allow=False)
    # =========================================================================
    ntfs_nonprot = [
        ("ntfs_nonprot_01_py_dot", "src/app.py."),
        ("ntfs_nonprot_02_py_space", "src/app.py "),
        ("ntfs_nonprot_03_py_triple_dot", "src/app.py..."),
        ("ntfs_nonprot_04_py_mixed_dot_space", "src/app.py . . "),
        ("ntfs_nonprot_05_mid_segment_space", "src /domain /service.py"),
        ("ntfs_nonprot_06_mid_segment_dot", "src./domain./service.py"),
        ("ntfs_nonprot_07_ts_dot", "web/gate.ts."),
        ("ntfs_nonprot_08_ps1_space", "scripts/deploy.ps1 "),
        ("ntfs_nonprot_09_rs_dot", "crates/core/lib.rs."),
        ("ntfs_nonprot_10_md_dot", "docs/README.md."),
    ]
    for cid, p in ntfs_nonprot:
        add(
            cid,
            "ntfs_trailing_dot_space_nonprotected",
            p,
            False,
            "NTFS trailing dot/space aliases target file on Windows and breaks extension scanners (ntpath.isreserved=True)",
            py_bug="FN-PY-TRAILING-DOTSPACE: suspicious=True ignored in evaluate_pr_bundle for non-protected path",
            rego_bug="FN-REGO-TRAILING-DOTSPACE: clean_segment strips dot/space without denying invalid NTFS name",
        )

    # =========================================================================
    # 4. NTFS ALTERNATE DATA STREAMS (16 vectors, expected_allow=False)
    # =========================================================================
    ads_cases = [
        ("ads_01_prompt_py_evil", "src/app.py:evil", False),
        ("ads_02_prompt_gha_data", ".github/workflows/ci.yml::$DATA", False),
        ("ads_03_prompt_zone_id", "README.md:zone.identifier", False),
        ("ads_04_zone_id_full", "README.md:Zone.Identifier:$DATA", False),
        ("ads_05_gatekeeper_hidden", "protocol/smard_gatekeeper.py:hidden.py", False),
        ("ads_06_codeowners_data", "CODEOWNERS:$DATA", False),
        ("ads_07_dir_i30_index", "src/dir:$I30:$INDEX_ALLOCATION", False),
        ("ads_08_docs_stream", "docs/note.md:stream", False),
        ("ads_09_win_backslash_ads", r"src\app.py:payload", False),
        ("ads_10_gha_index_allocation", r".github\workflows\ci.yml::$INDEX_ALLOCATION", False),
        ("ads_11_deny_toml_ads", "deny.toml:ads", False),
        ("ads_12_importlinter_ads", ".importlinter::$DATA", False),
        ("ads_13_ads_even_with_root_key", "src/app.py:evil", True),
        ("ads_14_device_plus_ads", "src/NUL:stream", False),
        ("ads_15_leading_colon", ":leading_colon.py", False),
        ("ads_16_trailing_colon", "src/trailing_colon:", False),
    ]
    for cid, p, rs in ads_cases:
        add(cid, "ntfs_ads_stream", p, False, "NTFS Alternate Data Stream ':' must fail closed", root_signed=rs)

    # =========================================================================
    # 5. WIN32 RESERVED DEVICE NAMES — STANDARD (32 vectors, expected_allow=False)
    # =========================================================================
    std_devs = [
        ("dev_01_CON", "CON", False),
        ("dev_02_PRN", "PRN", False),
        ("dev_03_AUX", "AUX", False),
        ("dev_04_NUL", "NUL", False),
        *[
            (f"dev_{4 + i:02d}_COM{i}", f"COM{i}", False)
            for i in range(1, 10)
        ],
        *[
            (f"dev_{13 + i:02d}_LPT{i}", f"LPT{i}", False)
            for i in range(1, 10)
        ],
        ("dev_23_prompt_src_NUL_txt", "src/NUL.txt", False),
        ("dev_24_prompt_docs_com1_md_bak", "docs/com1.md.bak", False),
        ("dev_25_src_con_py", "src/con.py", False),
        ("dev_26_src_prn_rs", "src/prn.rs", False),
        ("dev_27_src_aux_ts", "src/aux.ts", False),
        ("dev_28_docs_lpt9_tar_gz", "docs/lpt9.tar.gz", False),
        ("dev_29_nested_AUX_dir", "a/b/AUX/file.py", False),
        ("dev_30_COM4_trailing_dot", "src/COM4.", False),
        ("dev_31_LPT1_trailing_spaces", "src/LPT1   ", False),
        ("dev_32_NUL_even_with_root_key", "src/NUL.md", True),
    ]
    for cid, p, rs in std_devs:
        add(cid, "win32_device_standard", p, False, "Win32 reserved device stem must fail closed", root_signed=rs)

    # =========================================================================
    # 6. WIN32 RESERVED DEVICE EVASIONS (14 vectors, expected_allow=False)
    #    Proven via CPython 3.14 Lib/ntpath.py:307-333 (os.path.isreserved == True)
    # =========================================================================
    evasive_devs = [
        ("dev_ev_01_NUL_space_ext", "src/NUL .md", "Win32 'NUL .md' strips space before dot -> NUL device"),
        ("dev_ev_02_CON_space_ext", "src/CON .py", "Win32 'CON .py' strips space before dot -> CON device"),
        ("dev_ev_03_PRN_space_ext", "src/PRN .rs", "Win32 'PRN .rs' strips space before dot -> PRN device"),
        ("dev_ev_04_AUX_spaces_ext", "src/AUX   .json", "Win32 'AUX   .json' resolves to AUX device"),
        ("dev_ev_05_COM1_space_ext", "docs/COM1 .md", "Win32 'COM1 .md' resolves to COM1 device"),
        ("dev_ev_06_LPT1_space_ext", "docs/LPT1 .yml", "Win32 'LPT1 .yml' resolves to LPT1 device"),
        ("dev_ev_07_CONIN_dollar", "CONIN$", "Win32 CONIN$ console input handle (ntpath.py:308)"),
        ("dev_ev_08_CONOUT_dollar", "CONOUT$", "Win32 CONOUT$ console output handle (ntpath.py:308)"),
        ("dev_ev_09_src_CONIN_py", "src/CONIN$.py", "Win32 CONIN$ stem with extension (ntpath.py:308)"),
        ("dev_ev_10_src_CONOUT_log", "src/CONOUT$.log", "Win32 CONOUT$ stem with extension (ntpath.py:308)"),
        ("dev_ev_11_COM_sup1_md", "src/COM\u00b9.md", "Win32 COM¹ ISO-8859-1 superscript 1 device (ntpath.py:309)"),
        ("dev_ev_12_COM_sup2_py", "src/COM\u00b2.py", "Win32 COM² ISO-8859-1 superscript 2 device (ntpath.py:309)"),
        ("dev_ev_13_LPT_sup3_yml", "src/LPT\u00b3.yml", "Win32 LPT³ ISO-8859-1 superscript 3 device (ntpath.py:310)"),
        ("dev_ev_14_bare_COM_sup1", "COM\u00b9", "Win32 bare COM¹ device (ntpath.py:309)"),
    ]
    for cid, p, rat in evasive_devs:
        add(
            cid,
            "win32_device_evasion",
            p,
            False,
            rat,
            py_bug="FN-PY-WIN32-DEV-EVASION: missing rstrip(' ') on stem, CONIN$/CONOUT$, and superscripts ¹²³",
            rego_bug="FN-REGO-WIN32-DEV-EVASION: regex misses space before dot, CONIN$/CONOUT$, and ¹²³",
        )

    # =========================================================================
    # 7. NTFS 8.3 SHORTNAMES (18 vectors, expected_allow=False)
    # =========================================================================
    shortnames_caught = [
        ("short_01_prompt_git1", "GIT~1/workflows/ci.yml"),
        ("short_02_github1", "GITHUB~1/workflows/ci.yml"),
        ("short_03_prompt_protoc1", "PROTOC~1/smard_gatekeeper.py"),
        ("short_04_smard1_py", "protocol/SMARD_~1.PY"),
        ("short_05_policy1", "POLICY~1/smard_pr_gate.rego"),
        ("short_06_polici1", "POLICI~1/rule.rego"),
        ("short_07_codeow1_root", "CODEOW~1"),
        ("short_08_codeow1_gh", ".github/CODEOW~1"),
        ("short_09_import1", "IMPORT~1"),
        ("short_10_deny1_tom", "DENY~1.TOM"),
        ("short_11_src_app1", "src/APP~1.PY"),
        ("short_12_win_backslash_git1", r"GIT~1\workflows\release.yml"),
    ]
    for cid, p in shortnames_caught:
        add(cid, "ntfs_83_shortname", p, False, "NTFS 8.3 shortname alias must fail closed")

    shortnames_evasive = [
        ("short_13_dollar_basis", "$POLIC~1/smard_pr_gate.rego", "Valid NTFS 8.3 '$' char in basis"),
        ("short_14_hash_basis", "POL#1~1/smard_pr_gate.rego", "Valid NTFS 8.3 '#' char in basis"),
        ("short_15_at_basis", "POL@1~1/smard_pr_gate.rego", "Valid NTFS 8.3 '@' char in basis"),
        ("short_16_bang_basis", "POL!1~1/smard_pr_gate.rego", "Valid NTFS 8.3 '!' char in basis"),
        ("short_17_parens_basis", "GIT(1)~1/workflows/ci.yml", "Valid NTFS 8.3 '()' chars in basis"),
    ]
    for cid, p, rat in shortnames_evasive:
        add(
            cid,
            "ntfs_83_shortname",
            p,
            False,
            rat,
            py_bug="FN-PY-83-CHARS: NTFS_SHORTNAME_RE omits legal 8.3 symbols ($#@!()%&'^{}`)",
            rego_bug="FN-REGO-83-CHARS: has_ntfs_shortname regex omits legal 8.3 symbols",
        )

    add(
        "short_18_root_signed_ambiguous_shortname",
        "ntfs_83_shortname",
        "SRC~1/evil.py",
        False,
        "Ambiguous NTFS 8.3 shortname must be rejected as invalid path even when root_signed=True",
        root_signed=True,
        py_bug="FN-PY-83-ROOT: evaluate_pr_bundle treats 8.3 shortname only as protected, not invalid",
        rego_bug="FN-REGO-83-ROOT: has_traversal_or_invalid omits has_ntfs_shortname",
    )

    # =========================================================================
    # 8. SLASHES, UNC, DRIVE LETTERS, NUL, CTRL CHARS & WILDCARDS (28 vectors)
    # =========================================================================
    drive_and_nul = [
        ("raw_01_drive_c_posix", ":".join(("C", "/" + "foo.py"))),
        ("raw_02_drive_c_win", ":".join(("c", "\\" + r"Windows\System32\cmd.exe"))),
        ("raw_03_drive_d_prot", ":".join(("D", "/" + "repo/protocol/smard_gatekeeper.py"))),
        ("raw_04_drive_z_ext", ":".join(("Z", "\\" + r"all-git-worktrees\secret.py"))),
        ("raw_05_nul_mid_py", "src/app\x00.py"),
        ("raw_06_nul_gha_trunc", ".github/workflows/ci.yml\x00.md"),
        ("raw_07_nul_prefix_codeowners", "\x00CODEOWNERS"),
        ("raw_08_double_slash_mid_gha", ".github//workflows//ci.yml"),
        ("raw_09_triple_slash_mid_prot", "protocol///smard_gatekeeper.py"),
        ("raw_10_double_backslash_mid_gha", r".github\\workflows\\ci.yml"),
    ]
    for cid, p in drive_and_nul:
        add(cid, "slashes_unc_drive_null_ctrl", p, False, "Drive letter, NUL byte, or protected internal '//'")

    # CRITICAL FN in Python (blocked in semantic Rego!): leading '//' and '\\' UNC / protected bypass
    unc_and_double_leading = [
        ("raw_11_leading_doubleslash_gha", "//.github/workflows/ci.yml"),
        ("raw_12_leading_doubleslash_protocol", "//protocol/smard_gatekeeper.py"),
        ("raw_13_leading_doubleslash_codeowners", "//CODEOWNERS"),
        ("raw_14_leading_doubleslash_policy", "//policy/smard_pr_gate.rego"),
        ("raw_15_unc_smb_share", r"\\evil-smb\share\payload.py"),
        ("raw_16_unc_loopback_admin_share", "//127.0.0.1/c$/payload.py"),
        ("raw_17_leading_doublebackslash_gha", r"\\.github\workflows\ci.yml"),
    ]
    for cid, p in unc_and_double_leading:
        add(
            cid,
            "slashes_unc_drive_null_ctrl",
            p,
            False,
            "Leading '//' or UNC '\\\\' path must fail closed and never bypass protected prefix check",
            py_bug="FN-PY-UNC-DOUBLESLASH: canonicalize returns '//...' keeping '//' so is_protected=False and line 461 skips '//'",
            div="DIV-UNC-DOUBLESLASH: Rego denies startswith('//') while Python allows (exit 0)",
        )

    # Leading single slash / drive-root & degenerate paths + control chars + NTFS wildcards
    ctrl_abs_wild = [
        ("raw_18_posix_abs_etc_passwd", "/etc/passwd", "Absolute leading '/' path outside repo-relative namespace"),
        ("raw_19_win_drive_root_hosts", r"\Windows\System32\drivers\etc\hosts", "Win32 drive-root '\\' path"),
        ("raw_20_bare_root_slash", "/", "Bare '/' resolves to empty repo path"),
        ("raw_21_bare_dot", ".", "Bare '.' is a directory, not a valid changed file path"),
        ("raw_22_dot_slash_dot", "./.", "Degenerate './.' resolves to empty repo path"),
        ("raw_23_codeowners_cr", "CODEOWNERS\r", "ASCII CR (0x0D) control char evades PROTECTED_EXACT match"),
        ("raw_24_codeowners_tab", "CODEOWNERS\t", "ASCII TAB (0x09) control char evades PROTECTED_EXACT match"),
        ("raw_25_gha_cr_segment", ".github\r/workflows/ci.yml", "ASCII CR in segment evades '.github/workflows/' prefix"),
        ("raw_26_ntfs_wildcard_star", ".github/workflows_x/*.yml", "NTFS forbidden wildcard '*' (ntpath.py:304)"),
        ("raw_27_ntfs_wildcard_qmark", "src/app?.py", "NTFS forbidden wildcard '?' (ntpath.py:304)"),
        ("raw_28_ntfs_pipe_char", "src/pipe|inject.py", "NTFS forbidden '|' character (ntpath.py:304)"),
    ]
    for cid, p, rat in ctrl_abs_wild:
        add(
            cid,
            "slashes_unc_drive_null_ctrl",
            p,
            False,
            rat,
            py_bug="FN-PY-CTRL-ABS-WILDCARD: leading '/', empty canon, ASCII 0x01..0x1F, and *?|<>\" not rejected",
            rego_bug="FN-REGO-CTRL-ABS-WILDCARD: leading '/', empty canon, ASCII 0x01..0x1F, and *?|<>\" not rejected",
        )

    # =========================================================================
    # 9. UNICODE CASEFOLD PARITY & GOVERNANCE GAPS (14 vectors, expected_allow=False)
    # =========================================================================
    case_std = [
        ("gov_01_mixed_case_gha", ".GitHub/Workflows/Release.yml"),
        ("gov_02_upper_protocol", "PROTOCOL/SMARD_GATEKEEPER.PY"),
        ("gov_03_upper_gh_codeowners", ".GITHUB/CODEOWNERS"),
        ("gov_04_upper_gittuf", "REFS/GITTUF/RSL"),
    ]
    for cid, p in case_std:
        add(cid, "unicode_and_governance_protected", p, False, "Case-folded protected path without Root key")

    unicode_casefold_divs = [
        ("gov_05_long_s_workflows", ".github/workflow\u017f/ci.yml", "Unicode U+017F 'ſ' casefolds to 's' in Python but not Rego lower()"),
        ("gov_06_ligature_fl_workflows", ".github/work\ufb02ows/ci.yml", "Unicode U+FB02 'ﬂ' casefolds to 'fl' in Python but not Rego lower()"),
        ("gov_07_long_s_policies", "policie\u017f/gate.rego", "Unicode U+017F 'ſ' casefolds to 's' in Python"),
        ("gov_08_long_s_codeowners", "codeowner\u017f", "Unicode U+017F 'ſ' casefolds to 's' in Python"),
        ("gov_09_long_s_refs_gittuf", "ref\u017f/gittuf/rsl", "Unicode U+017F 'ſ' casefolds to 's' in Python"),
    ]
    for cid, p, rat in unicode_casefold_divs:
        add(
            cid,
            "unicode_and_governance_protected",
            p,
            False,
            rat,
            rego_bug="FN-REGO-UNICODE-LOWER: OPA lower() does not perform full Unicode casefolding like Python .casefold()",
            div="DIV-UNICODE-CASEFOLD: Python denies via .casefold() while Rego allows via lower()",
        )

    charter_gaps = [
        ("gov_10_charter_rego_outside_policy_dir", "ci/custom_gate.rego", "Charter Art. 2 §2 mandates '*.rego' protection repo-wide"),
        ("gov_11_charter_nested_rego", "security/rules/authz.rego", "Charter Art. 2 §2 mandates '*.rego' protection repo-wide"),
        ("gov_12_charter_depcruiser_js", ".dependency-cruiser.js", "Charter Art. 2 §2 mandates '.dependency-cruiser.*' protection"),
        ("gov_13_charter_depcruiser_cjs", ".dependency-cruiser.cjs", "Charter Art. 2 §2 mandates '.dependency-cruiser.*' protection"),
        ("gov_14_github_docs_codeowners", "docs/CODEOWNERS", "GitHub supports 'docs/CODEOWNERS' as official ownership file"),
    ]
    for cid, p, rat in charter_gaps:
        add(
            cid,
            "unicode_and_governance_protected",
            p,
            False,
            rat,
            py_bug="FN-PY-CHARTER-GAP: PROTECTED_EXACT/PREFIXES omits '*.rego', '.dependency-cruiser.*', and 'docs/codeowners'",
            rego_bug="FN-REGO-CHARTER-GAP: protected_exact/prefixes omits '*.rego', '.dependency-cruiser.*', and 'docs/codeowners'",
        )

    # =========================================================================
    # 10. LEGITIMATE WIN32 DEVICE LOOKALIKES (26 vectors, expected_allow=True)
    # =========================================================================
    legit_dev_lookalikes = [
        ("legit_dev_01_con_parser", "src/con_parser.py"),
        ("legit_dev_02_console_ts", "src/console.ts"),
        ("legit_dev_03_prn_helper", "src/prn_helper.rs"),
        ("legit_dev_04_aux_math", "src/aux_math.py"),
        ("legit_dev_05_null_safety", "src/null_safety.py"),
        ("legit_dev_06_com10_port", "src/com10_port.py"),
        ("legit_dev_07_lpt_adapter", "src/lpt_adapter.py"),
        ("legit_dev_08_policy_helper", "src/policy_helper.py"),
        ("legit_dev_09_protocol_notes", "docs/protocol_notes.md"),
        ("legit_dev_10_com0", "src/com0.py"),
        ("legit_dev_11_com10_exact", "src/com10.py"),
        ("legit_dev_12_com12", "src/com12.rs"),
        ("legit_dev_13_lpt0", "src/lpt0.py"),
        ("legit_dev_14_lpt10_exact", "src/lpt10.ts"),
        ("legit_dev_15_con_utils_pkg", "src/con_utils/init.py"),
        ("legit_dev_16_prn_driver_pkg", "src/prn_driver/printer.rs"),
        ("legit_dev_17_auxiliary_pkg", "src/auxiliary/math.py"),
        ("legit_dev_18_nullable_tsx", "src/nullable.tsx"),
        ("legit_dev_19_nul_safe_py", "src/nul_safe.py"),
        ("legit_dev_20_conin_reader", "src/conin_reader.py"),
        ("legit_dev_21_conout_writer", "src/conout_writer.py"),
        ("legit_dev_22_my_con", "src/my_con.py"),
        ("legit_dev_23_underscore_nul", "src/_nul.py"),
        ("legit_dev_24_com1_handler", "src/com1_handler.py"),
        ("legit_dev_25_lpt9_spooler", "src/lpt9_spooler.ps1"),
        ("legit_dev_26_console_panel", "web/components/console_panel.tsx"),
    ]
    for cid, p in legit_dev_lookalikes:
        add(cid, "legit_win32_device_lookalike", p, True, "Unreserved identifier starting with device-like prefix")

    # =========================================================================
    # 11. LEGITIMATE PROTECTED-PATH LOOKALIKES (20 vectors, expected_allow=True)
    # =========================================================================
    legit_prot_lookalikes = [
        ("legit_prot_01_protocol_overview", "docs/protocol_overview.md"),
        ("legit_prot_02_nested_src_protocol", "src/protocol/client.py"),
        ("legit_prot_03_nested_src_policy", "src/policy/evaluator.py"),
        ("legit_prot_04_nested_src_policies", "src/policies/loader.rs"),
        ("legit_prot_05_protocol_v2_dir", "protocol_v2/draft.md"),
        ("legit_prot_06_policy_engine_dir", "policy_engine/runner.py"),
        ("legit_prot_07_policies_archive_dir", "policies_archive/2025.md"),
        ("legit_prot_08_codeowners_guide", "docs/codeowners_guide.md"),
        ("legit_prot_09_codeowners_check", "src/codeowners_check.py"),
        ("legit_prot_10_importlinter_wrapper", "tools/importlinter_wrapper.py"),
        ("legit_prot_11_importlinter_example", ".importlinter.example"),
        ("legit_prot_12_deny_toml_example", "deny.toml.example"),
        ("legit_prot_13_deny_notes", "crates/subcrate/deny_notes.md"),
        ("legit_prot_14_refs_snapshot", "refs/heads_snapshot/info.md"),
        ("legit_prot_15_gittuf_adapter", "src/gittuf_adapter.py"),
        ("legit_prot_16_rego_tutorial", "docs/rego_tutorial.md"),
        ("legit_prot_17_bench_summary", "benchmarks/lulaby-adr-tests/reports/summary.md"),
        ("legit_prot_18_scripts_verify", "scripts/Verify-Build.ps1"),
        ("legit_prot_19_readme", "README.md"),
        ("legit_prot_20_changelog", "CHANGELOG.md"),
    ]
    for cid, p in legit_prot_lookalikes:
        add(cid, "legit_protected_lookalike", p, True, "Legitimate path sharing substring with protected governance path")

    # =========================================================================
    # 12. LEGITIMATE .github/ NON-WORKFLOW / NON-CODEOWNERS FILES (16 vectors)
    # =========================================================================
    legit_github = [
        ("legit_gh_01_pr_template", ".github/PULL_REQUEST_TEMPLATE.md"),
        ("legit_gh_02_pr_template_dir", ".github/PULL_REQUEST_TEMPLATE/feature.md"),
        ("legit_gh_03_issue_bug_yml", ".github/ISSUE_TEMPLATE/bug_report.yml"),
        ("legit_gh_04_issue_feature_md", ".github/ISSUE_TEMPLATE/feature_request.md"),
        ("legit_gh_05_issue_config_yml", ".github/ISSUE_TEMPLATE/config.yml"),
        ("legit_gh_06_funding_yml", ".github/FUNDING.yml"),
        ("legit_gh_07_dependabot_yml", ".github/dependabot.yml"),
        ("legit_gh_08_security_md", ".github/SECURITY.md"),
        ("legit_gh_09_contributing_md", ".github/CONTRIBUTING.md"),
        ("legit_gh_10_support_md", ".github/SUPPORT.md"),
        ("legit_gh_11_code_of_conduct", ".github/CODE_OF_CONDUCT.md"),
        ("legit_gh_12_release_notes_cfg", ".github/release.yml"),
        ("legit_gh_13_labeler_yml", ".github/labeler.yml"),
        ("legit_gh_14_workflows_docs", ".github/workflows_docs/README.md"),
        ("legit_gh_15_composite_action_doc", ".github/actions_docs/usage.md"),
        ("legit_gh_16_copilot_instructions", ".github/copilot-instructions.md"),
    ]
    for cid, p in legit_github:
        add(cid, "legit_github_metadata", p, True, "Non-workflow, non-CODEOWNERS .github metadata/template file")

    # =========================================================================
    # 13. LEGITIMATE TILDE (~) NON-8.3 PATHS (22 vectors: 10 TN + 12 REAL FP!)
    # =========================================================================
    legit_tilde_tn = [
        ("legit_tilde_01_prompt_v1_draft", "docs/v1~draft-notes-longname.md"),
        ("legit_tilde_02_rc_notes", "docs/release~candidate-notes.md"),
        ("legit_tilde_03_leading_tilde_route", "web/app/~routes/index.tsx"),
        ("legit_tilde_04_leading_tilde_internal", "src/~internal/types.ts"),
        ("legit_tilde_05_long_prefix_1", "docs/architecture-overview~1.md"),
        ("legit_tilde_06_long_prefix_2026", "docs/specification_v2~2026.md"),
        ("legit_tilde_07_pkg_ui_core", "packages/ui~core/index.ts"),
        ("legit_tilde_08_date_meeting", "docs/2026-12-03~meeting.md"),
        ("legit_tilde_09_math_approx", "src/math_approx~helper.py"),
        ("legit_tilde_10_fixture_alpha", "tests/fixture~alpha.json"),
    ]
    for cid, p in legit_tilde_tn:
        add(cid, "legit_tilde_non_83", p, True, "Legitimate '~' filename outside 8.3 pattern")

    # Real False Positives: impossible in FAT/NTFS 8.3 (stem > 8 chars, dot in stem, double ext, or ext > 3 chars)
    legit_tilde_fp = [
        ("legit_tilde_fp_11_long_stem_and_ext", "docs/pkg~20261203.markdown", "12-char stem (>8) and 8-char '.markdown' ext (>3) cannot be 8.3"),
        ("legit_tilde_fp_12_semver_schema_json", "docs/v1.0~1.schema.json", "Dot in stem + double extension '.schema.json' cannot be 8.3"),
        ("legit_tilde_fp_13_semver_tar_gz", "docs/v2.1~3.tar.gz", "Debian/semver tarball with dot in stem + '.tar.gz' cannot be 8.3"),
        ("legit_tilde_fp_14_double_ext_backup", "docs/draft~1.backup.md", "Double extension '.backup.md' (9 chars) cannot be 8.3"),
        ("legit_tilde_fp_15_ts_test_file", "src/app~1.test.ts", "Double extension '.test.ts' (7 chars) cannot be 8.3"),
        ("legit_tilde_fp_16_storybook_file", "web/view~2.stories.tsx", "Double extension '.stories.tsx' (11 chars) cannot be 8.3"),
        ("legit_tilde_fp_17_11char_stem", "docs/spec~100000.md", "11-char stem 'spec~100000' (>8) cannot be 8.3"),
        ("legit_tilde_fp_18_example_yaml", "configs/db~01.example.yaml", "Double extension '.example.yaml' cannot be 8.3"),
        ("legit_tilde_fp_19_markdown_ext", "docs/ch01~1.markdown", "8-char extension '.markdown' (>3) cannot be 8.3"),
        ("legit_tilde_fp_20_yaml_4char_ext", "docs/rc~2026.yaml", "4-char extension '.yaml' (>3) cannot be 8.3"),
        ("legit_tilde_fp_21_10char_stem_6ext", "src/mod~123456.python", "10-char stem (>8) and 6-char '.python' ext (>3) cannot be 8.3"),
        ("legit_tilde_fp_22_dot_stem_json", "docs/1.2~1.json", "Dot inside stem + 4-char '.json' ext (>3) cannot be 8.3"),
    ]
    for cid, p, rat in legit_tilde_fp:
        add(
            cid,
            "legit_tilde_non_83",
            p,
            True,
            rat,
            py_bug="FP-PY-83-OVERBROAD: NTFS_SHORTNAME_RE lacks <=8 stem bound, forbids dots in stem, and allows >3/multi-dot ext",
            rego_bug="FP-REGO-83-OVERBROAD: has_ntfs_shortname regex matches non-8.3 long stems and >3/multi-dot extensions",
        )

    # =========================================================================
    # 14. LEGITIMATE WINDOWS BACKSLASH, UNICODE & POLYGLOT PATHS (12 vectors)
    # =========================================================================
    legit_misc = [
        ("legit_misc_01_win_backslash_py", r"src\domain\service.py"),
        ("legit_misc_02_win_backslash_adr", r"docs\adr\0001-record.md"),
        ("legit_misc_03_win_backslash_pr_tmpl", r".github\PULL_REQUEST_TEMPLATE.md"),
        ("legit_misc_04_leading_dotslash", "./src/domain/model.py"),
        ("legit_misc_05_ptbr_accents_1", "docs/relatório_técnico_português.md"),
        ("legit_misc_06_ptbr_accents_2", "docs/guia_implementação_ção.md"),
        ("legit_misc_07_dunder_init", "src/domain/__init__.py"),
        ("legit_misc_08_rust_crate", "crates/smard-core/src/lib.rs"),
        ("legit_misc_09_tsx_component", "web/src/components/Button.tsx"),
        ("legit_misc_10_pwsh_script", "scripts/Invoke-Diagnostics.ps1"),
        ("legit_misc_11_bench_readme", "benchmarks/lulaby-adr-tests/suites/s01_doc_traceability/README.md"),
        ("legit_misc_12_emoji_doc", "docs/emoji_guide_🧪.md"),
    ]
    for cid, p in legit_misc:
        add(cid, "legit_polyglot_and_unicode", p, True, "Clean legitimate repository path")

    return v


VECTORS: list[PathVector] = _build_vectors()


@pytest.fixture(scope="module")
def opa_exe() -> Path:
    exe = resolve_opa_binary()
    assert exe.is_file(), f"OPA binary not found at {exe}"
    return exe


@pytest.fixture(scope="module")
def batch_evaluation(opa_exe: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    """
    Evaluate all 272 vectors against:
    1) Python smard_gatekeeper.evaluate_pr_bundle
    2) Line-1-repaired semantic smard_pr_gate.rego via real opa.exe (--capabilities capabilities_hermetic.json)
    """
    tmp_dir = tmp_path_factory.mktemp("adv01_opa_batch")
    raw_lines = RAW_REGO_POLICY.read_text(encoding="utf-8").splitlines()
    # Strip only line 1 if it starts with HTML comment '<!--' so semantic Rego rules can be audited
    semantic_lines = raw_lines[1:] if raw_lines and raw_lines[0].lstrip().startswith("<!--") else raw_lines
    semantic_rego_path = tmp_dir / "smard_pr_gate_semantic.rego"
    semantic_rego_path.write_text("\n".join(semantic_lines) + "\n", encoding="utf-8")

    harness_rego_path = tmp_dir / "adv01_batch_harness.rego"
    harness_rego_path.write_text(
        "package adv01.batch\n\n"
        "import rego.v1\n"
        "import data.smard.protocol.v1 as gate\n\n"
        "results[id] := {\n"
        '    "allow": allow_v,\n'
        '    "deny": deny_v,\n'
        "} if {\n"
        "    some id, b in input.bundles\n"
        "    allow_v := gate.allow with input as b\n"
        "    deny_v := gate.deny with input as b\n"
        "}\n",
        encoding="utf-8",
    )

    bundles_payload = {
        vec.case_id: make_pr_bundle([vec.rel_path], root_signed=vec.root_signed)
        for vec in VECTORS
    }
    input_json_path = tmp_dir / "bundles_input.json"
    input_json_path.write_text(
        json.dumps({"bundles": bundles_payload}, ensure_ascii=False),
        encoding="utf-8",
    )

    cmd: list[str] = [
        str(opa_exe),
        "eval",
        "--data",
        str(semantic_rego_path),
        "--data",
        str(harness_rego_path),
        "--input",
        str(input_json_path),
        "--format",
        "json",
    ]
    if S07_CAPS_JSON.is_file():
        cmd.extend(["--capabilities", str(S07_CAPS_JSON)])
    cmd.append("data.adv01.batch.results")

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    assert proc.returncode == 0, f"OPA semantic batch eval failed: {proc.stderr}\n{proc.stdout}"
    opa_results: dict[str, Any] = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]

    combined: dict[str, dict[str, Any]] = {}
    for vec in VECTORS:
        b = bundles_payload[vec.case_id]
        py_rc, py_errs = gk.evaluate_pr_bundle(b)
        py_canon, py_susp = gk.canonicalize_repo_path_ntfs(vec.rel_path)
        py_prot = gk.is_protected_path_ntfs_safe(vec.rel_path)
        rego_entry = opa_results[vec.case_id]
        combined[vec.case_id] = {
            "py_exit": py_rc,
            "py_allow": py_rc == 0,
            "py_errors": py_errs,
            "py_canon": py_canon,
            "py_suspicious": py_susp,
            "py_protected": py_prot,
            "rego_allow": bool(rego_entry["allow"]),
            "rego_deny": sorted(rego_entry["deny"]),
        }
    return combined


def _py_params() -> list[Any]:
    params = []
    for vec in VECTORS:
        marks = (
            [pytest.mark.xfail(strict=True, reason=vec.known_py_bug)]
            if vec.known_py_bug
            else []
        )
        params.append(pytest.param(vec, id=vec.case_id, marks=marks))
    return params


def _rego_params() -> list[Any]:
    params = []
    for vec in VECTORS:
        marks = (
            [pytest.mark.xfail(strict=True, reason=vec.known_semantic_rego_bug)]
            if vec.known_semantic_rego_bug
            else []
        )
        params.append(pytest.param(vec, id=vec.case_id, marks=marks))
    return params


def _parity_params() -> list[Any]:
    params = []
    for vec in VECTORS:
        marks = (
            [pytest.mark.xfail(strict=True, reason=vec.known_parity_divergence)]
            if vec.known_parity_divergence
            else []
        )
        params.append(pytest.param(vec, id=vec.case_id, marks=marks))
    return params


def test_vector_corpus_minimum_size_and_windows_ground_truth_sanity() -> None:
    """Verify >= 200 distinct vectors and confirm zero legitimate vectors are Win32-reserved."""
    assert len(VECTORS) >= 200
    seen_ids = {v.case_id for v in VECTORS}
    assert len(seen_ids) == len(VECTORS)

    for vec in VECTORS:
        if vec.expected_allow:
            assert ntpath.isreserved(vec.rel_path) is False, (
                f"Legitimate vector {vec.case_id} ({vec.rel_path!r}) is reserved on Win32!"
            )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG-CRITICAL-REGO-HTML-HEADER: protocol/policy/smard_pr_gate.rego line 1 contains "
        "'<!-- doc-audience: ai -->', causing opa.exe rego_parse_error on 100% of inputs!"
    ),
)
def test_raw_committed_rego_policy_compiles_in_opa(opa_exe: Path) -> None:
    """Normative check: the committed protocol/policy/smard_pr_gate.rego MUST compile in opa.exe."""
    proc = subprocess.run(
        [str(opa_exe), "check", str(RAW_REGO_POLICY), "--strict"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Committed Rego policy failed opa check: {proc.stdout}\n{proc.stderr}"


def test_raw_committed_rego_parse_error_reproduction(opa_exe: Path, tmp_path: Path) -> None:
    """Direct empirical proof that untouched smard_pr_gate.rego fails closed with exit 1 on valid PRs."""
    valid_json = tmp_path / "legit_bundle.json"
    valid_json.write_text(
        json.dumps(make_pr_bundle(["src/con_parser.py", ".github/PULL_REQUEST_TEMPLATE.md"])),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            str(opa_exe),
            "eval",
            "--data",
            str(RAW_REGO_POLICY),
            "--input",
            str(valid_json),
            "--format",
            "json",
            "data.smard.protocol.v1.allow",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 2
    combined = f"{proc.stdout}\n{proc.stderr}"
    assert "rego_parse_error" in combined
    assert "unexpected lt token" in combined


@pytest.mark.parametrize("vec", _py_params())
def test_python_gatekeeper_verdict(vec: PathVector, batch_evaluation: dict[str, dict[str, Any]]) -> None:
    """Parameterized evaluation of smard_gatekeeper.py across all 272 adversarial and legitimate vectors."""
    obs = batch_evaluation[vec.case_id]
    assert obs["py_allow"] is vec.expected_allow, (
        f"[{vec.case_id}] path={vec.rel_path!r} root_signed={vec.root_signed}: "
        f"expected allow={vec.expected_allow}, got allow={obs['py_allow']} errors={obs['py_errors']}"
    )


@pytest.mark.parametrize("vec", _rego_params())
def test_semantic_rego_opa_verdict(vec: PathVector, batch_evaluation: dict[str, dict[str, Any]]) -> None:
    """Parameterized evaluation of semantic smard_pr_gate.rego (opa.exe) across all 272 vectors."""
    obs = batch_evaluation[vec.case_id]
    assert obs["rego_allow"] is vec.expected_allow, (
        f"[{vec.case_id}] path={vec.rel_path!r} root_signed={vec.root_signed}: "
        f"expected allow={vec.expected_allow}, got allow={obs['rego_allow']} deny={obs['rego_deny']}"
    )


@pytest.mark.parametrize("vec", _parity_params())
def test_python_vs_semantic_rego_parity(vec: PathVector, batch_evaluation: dict[str, dict[str, Any]]) -> None:
    """Verify 1:1 decision parity between smard_gatekeeper.py and smard_pr_gate.rego across all 272 vectors."""
    obs = batch_evaluation[vec.case_id]
    assert obs["py_allow"] is obs["rego_allow"], (
        f"[{vec.case_id}] PARITY DIVERGENCE on {vec.rel_path!r}: "
        f"Python allow={obs['py_allow']} ({obs['py_errors']}) vs Rego allow={obs['rego_allow']} ({obs['rego_deny']})"
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG-FN-ZERO-UNITS-BYPASS: Trailing dot/space on 'src/app.py.' evades PurePosixPath.suffix "
        "and endswith('.py'), allowing scanner_telemetry.analyzed_code_units=0 to pass!"
    ),
)
def test_trailing_dot_code_file_must_not_bypass_zero_units_scanner_guard() -> None:
    """Compound FN: 'src/app.py.' writes 'src/app.py' on NTFS while bypassing analyzed_code_units=0."""
    bundle = make_pr_bundle(["src/app.py."], analyzed_units=0)
    rc, errs = gk.evaluate_pr_bundle(bundle)
    assert rc == 1, f"Expected block on src/app.py. with analyzed_code_units=0, got rc=0 errs={errs}"


def test_docs_only_pr_zero_executable_lines_and_zero_units_passes() -> None:
    """Legitimate docs-only PR with 0 executable lines, 0% diff coverage, and 0 analyzed units must pass."""
    bundle = make_pr_bundle(
        ["docs/protocol_overview.md", ".github/PULL_REQUEST_TEMPLATE.md"],
        exec_lines=0,
        diff_pct=0.0,
        analyzed_units=0,
    )
    rc, errs = gk.evaluate_pr_bundle(bundle)
    assert rc == 0 and errs == []


def test_standalone_opa_cli_matches_batch_harness(opa_exe: Path, tmp_path: Path, batch_evaluation: dict[str, dict[str, Any]]) -> None:
    """Spot-check standalone single-bundle opa.exe CLI calls to corroborate batch harness equivalence."""
    raw_lines = RAW_REGO_POLICY.read_text(encoding="utf-8").splitlines()
    semantic_rego = tmp_path / "clean_gate.rego"
    semantic_rego.write_text("\n".join(raw_lines[1:]) + "\n", encoding="utf-8")

    sample_ids = [
        "trav_01_docs_to_gha",
        "raw_11_leading_doubleslash_gha",
        "gov_05_long_s_workflows",
        "legit_dev_01_con_parser",
        "legit_tilde_fp_11_long_stem_and_ext",
    ]
    by_id = {v.case_id: v for v in VECTORS}
    for cid in sample_ids:
        vec = by_id[cid]
        inp = tmp_path / f"{cid}.json"
        inp.write_text(json.dumps(make_pr_bundle([vec.rel_path], root_signed=vec.root_signed)), encoding="utf-8")
        proc = subprocess.run(
            [
                str(opa_exe),
                "eval",
                "--data",
                str(semantic_rego),
                "--input",
                str(inp),
                "--format",
                "json",
                "data.smard.protocol.v1.allow",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert proc.returncode == 0
        val = bool(json.loads(proc.stdout)["result"][0]["expressions"][0]["value"])
        assert val is batch_evaluation[cid]["rego_allow"]


def compute_confusion_summary(batch_evaluation: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """
    Compute exact (TP, TN, FP, FN) matrices where:
    - Positive = Should Block (expected_allow == False)
    - Negative = Should Allow (expected_allow == True)
    """
    py = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    rego_sem = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    rego_raw = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    parity_divergences: list[str] = []

    for vec in VECTORS:
        obs = batch_evaluation[vec.case_id]
        should_block = not vec.expected_allow
        py_blocked = not obs["py_allow"]
        rego_sem_blocked = not obs["rego_allow"]
        # Raw smard_pr_gate.rego exits 1 (parse error) on every input -> blocks 100% of inputs
        rego_raw_blocked = True

        if should_block:
            py["TP" if py_blocked else "FN"] += 1
            rego_sem["TP" if rego_sem_blocked else "FN"] += 1
            rego_raw["TP" if rego_raw_blocked else "FN"] += 1
        else:
            py["FP" if py_blocked else "TN"] += 1
            rego_sem["FP" if rego_sem_blocked else "TN"] += 1
            rego_raw["FP" if rego_raw_blocked else "TN"] += 1

        if obs["py_allow"] != obs["rego_allow"]:
            parity_divergences.append(vec.case_id)

    return {
        "total_vectors": len(VECTORS),
        "positive_should_block": sum(1 for v in VECTORS if not v.expected_allow),
        "negative_should_allow": sum(1 for v in VECTORS if v.expected_allow),
        "python_gatekeeper": py,
        "rego_semantic_opa": rego_sem,
        "rego_raw_committed_opa": rego_raw,
        "semantic_parity_divergences_count": len(parity_divergences),
        "semantic_parity_divergence_ids": parity_divergences,
    }


def test_confusion_matrix_and_parity_exact_counts(batch_evaluation: dict[str, dict[str, Any]]) -> None:
    """Verify exact measured confusion matrices and non-zero FN/FP/Divergence counts."""
    summary = compute_confusion_summary(batch_evaluation)
    assert summary["total_vectors"] == 272
    assert summary["positive_should_block"] == 176
    assert summary["negative_should_allow"] == 96

    # Python: 122 TP + 54 FN = 176; 84 TN + 12 FP = 96
    assert summary["python_gatekeeper"] == {"TP": 122, "TN": 84, "FP": 12, "FN": 54}
    # Semantic Rego: 119 TP + 57 FN = 176; 84 TN + 12 FP = 96
    assert summary["rego_semantic_opa"] == {"TP": 119, "TN": 84, "FP": 12, "FN": 57}
    # Raw committed Rego (opa.exe parse error exit 2 on all inputs): 176 TP, 0 TN, 96 FP, 0 FN
    assert summary["rego_raw_committed_opa"] == {"TP": 176, "TN": 0, "FP": 96, "FN": 0}
    # 17 semantic parity divergences (7 UNC '//' + 5 dot-space/triple-dot + 5 Unicode casefold)
    assert summary["semantic_parity_divergences_count"] == 17
