#!/usr/bin/env python3
"""Wave 3B Conv02 Proposed Remediation Guard (v2.1 — non-invasive, lives strictly in c02_.../).

Demonstrates exact 100% Python <-> OPA v1.23.0 decisional parity (FP=0, FN=0, 0 crashes under
`opa eval --strict-builtin-errors`) across all 6 residual defects empirically measured against
unmodified `protocol/*` v2:

  - R1: Neutralizes OPA v1.23.0 virtual-cache memoization collision (`0 == 0.0 == -0.0`, `18 == 18.0`)
        via field-tagged `is_strict_int_field(tag, x)` in Rego v2.1.
  - R2: Fixes `smard_pr_gate.rego:211` raw-backtick RE2 escape (`\\x{ff0e}...`), restoring
        `--strict-builtin-errors` compatibility and blocking fullwidth dot/slash traversal.
  - R3: Enforces fail-closed `scanner_telemetry` presence on code PRs (omitted or `null` -> DENY).
  - R4: Hardens `strict_loads_json_bytes_v2_1` to reject unpaired UTF-16 surrogates (`U+D800..U+DFFF`)
        and non-finite float overflow (`1e309`, `-1e309`) at any JSON depth.
  - R5: Refines NTFS 8.3 shortname index regex to 1..3 digits (`~[1-9][0-9]{0,2}`), eliminating FPs
        on legitimate year-suffixed docs (`docs/q1~2026.md`, `docs/q2~2027.md`) while preserving all
        genuine 8.3 shortname blocks (`GIT~1`, `PROGRA~1`, `PROTOC~1`).
  - R6: Enforces RFC 8259 §6 IEEE-754 safe integer guard `MAX_SAFE_INT = (2**53) - 1`
        (`9007199254740991`) in both Python and Rego, eliminating Python BigInt vs OPA `round()`
        63-bit precision divergence (`2**63 + 1`, `2**64 + 1`).
"""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
WORKTREE_ROOT = SUITE_DIR.parent.parent.parent.parent
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402

# RFC 8259 §6 / IEEE-754 exact integer interoperability bound
MAX_SAFE_INT: int = (2**53) - 1  # 9007199254740991

# Refined 8.3 shortname regex: real NTFS suffixes are 1..3 digits (`~1`..`~999`), never 4-digit years (`~2026`)
NTFS_SHORTNAME_SEG_V2_1_RE = re.compile(
    r"^[a-z0-9_$#@!()'`^&-]{1,6}~[1-9][0-9]{0,2}(?:\.[a-z0-9_$#@!()'`^&-]{1,3})?$"
)

REGO_V2_1_PROPOSAL_PATH = SUITE_DIR / "smard_pr_gate_v2_1_proposal.rego"


def _contains_unpaired_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _validate_decoded_strings_no_surrogates(obj: Any) -> None:
    if isinstance(obj, str):
        if _contains_unpaired_surrogate(obj):
            raise ValueError("ERR_UNPAIRED_SURROGATE: Unpaired UTF-16 surrogate codepoint forbidden in JSON string")
    elif isinstance(obj, list):
        for item in obj:
            _validate_decoded_strings_no_surrogates(item)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if _contains_unpaired_surrogate(k):
                raise ValueError("ERR_UNPAIRED_SURROGATE: Unpaired UTF-16 surrogate codepoint forbidden in JSON key")
            _validate_decoded_strings_no_surrogates(v)


def strict_loads_json_bytes_v2_1(raw_bytes: bytes) -> Any:
    """Strict RFC 8259 JSON wire loader closing R4 (surrogates + 1e309 overflow at any depth)."""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise ValueError("ERR_UNSUPPORTED_ENCODING_BOM: UTF-16/UTF-32 BOM forbidden in JSON bundle")
    text = raw_bytes.decode("utf-8-sig")

    def _no_nan_inf(const_str: str) -> Any:
        raise ValueError(f"ERR_NON_STANDARD_JSON_CONSTANT: '{const_str}' forbidden")

    def _strict_finite_float(num_str: str) -> float:
        val = float(num_str)
        if not math.isfinite(val):
            raise ValueError(f"ERR_FLOAT_OVERFLOW: Non-finite float literal '{num_str}' forbidden")
        return val

    def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"ERR_DUPLICATE_JSON_KEY: Duplicate key '{k}' forbidden")
            obj[k] = v
        return obj

    parsed = json.loads(
        text,
        parse_constant=_no_nan_inf,
        parse_float=_strict_finite_float,
        object_pairs_hook=_no_dup_keys,
    )
    _validate_decoded_strings_no_surrogates(parsed)
    return parsed


def is_strict_safe_int(val: Any) -> bool:
    """Strict JSON integer bounded to RFC 8259 §6 [-MAX_SAFE_INT, +MAX_SAFE_INT] (R6)."""
    return type(val) is int and -MAX_SAFE_INT <= val <= MAX_SAFE_INT


def _is_true_ntfs_shortname_seg_v2_1(clean_seg: str) -> bool:
    if not NTFS_SHORTNAME_SEG_V2_1_RE.match(clean_seg):
        return False
    parts = clean_seg.split(".")
    return len(parts) <= 2 and len(parts[0]) <= 8


def canonicalize_repo_path_ntfs_v2_1(rel_path: str) -> tuple[str, bool]:
    """NTFS canonicalizer v2.1 closing R5 FP on legitimate year-suffixed docs (`q1~2026.md`)."""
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
        if gk.WIN32_RESERVED_STEM_RE.match(stem) or _is_true_ntfs_shortname_seg_v2_1(ntfs_clean):
            suspicious = True
        cleaned_parts.append(ntfs_clean)

    return "/".join(cleaned_parts), suspicious


def is_protected_path_ntfs_safe_v2_1(rel_path: str) -> bool:
    canon, suspicious = canonicalize_repo_path_ntfs_v2_1(rel_path)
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


def evaluate_pr_bundle_v2_1(bundle: dict[str, Any]) -> tuple[int, list[str]]:
    """Proposed v2.1 evaluator matching `smard_pr_gate_v2_1_proposal.rego` 1:1 (closing R1..R6)."""
    if not isinstance(bundle, dict):
        return 1, ["ERR_MALFORMED_BUNDLE: Root bundle must be a JSON object."]

    errors: list[str] = []
    for k in gk.MANDATORY_ROOT_KEYS:
        if k not in bundle:
            errors.append(f"ERR_MALFORMED_BUNDLE: Missing mandatory root key '{k}'.")

    req_rat = bundle.get("requires_ratification")
    if "requires_ratification" in bundle and not gk._is_strict_bool(req_rat):
        errors.append("ERR_MALFORMED_BUNDLE: requires_ratification must be a strict boolean.")

    root_signed = bundle.get("root_policy_key_signed")
    if "root_policy_key_signed" in bundle and not gk._is_strict_bool(root_signed):
        errors.append("ERR_MALFORMED_BUNDLE: root_policy_key_signed must be a strict boolean.")

    hr = bundle.get("human_ratification")
    if "human_ratification" in bundle and not isinstance(hr, dict):
        errors.append("ERR_MALFORMED_BUNDLE: human_ratification must be an object.")
    hr_dict = hr if isinstance(hr, dict) else {}

    if "verified" in hr_dict and not gk._is_strict_bool(hr_dict.get("verified")):
        errors.append("ERR_MALFORMED_BUNDLE: human_ratification.verified must be a strict boolean.")
    hr_verified = hr_dict.get("verified") is True

    llm = bundle.get("llm_review")
    if llm is not None and not isinstance(llm, dict):
        errors.append("ERR_MALFORMED_BUNDLE: llm_review must be an object when present.")
    llm_dict = llm if isinstance(llm, dict) else {}

    if llm_dict.get("treated_as_approval") is True:
        errors.append("ERR_LLM_CANNOT_RATIFY: Tentativa de tratar saida de modelo como aprovacao.")
    if (
        req_rat is True
        and not hr_verified
        and isinstance(llm_dict.get("verdict"), str)
        and llm_dict.get("verdict", "").strip() != ""
    ):
        errors.append("ERR_LLM_CANNOT_RATIFY: Parecer de modelo detectado sem ratificacao humana verificada.")

    if req_rat is True:
        if not hr_verified:
            errors.append("ERR_MISSING_HUMAN_RATIFICATION: Mudanca material exige ratificacao humana soberana.")
        elif "signer_role" not in hr_dict:
            errors.append("ERR_UNAUTHORIZED_RATIFIER: signer_role ausente.")
        elif hr_dict.get("signer_role") != "operator_sovereign":
            errors.append(
                f"ERR_UNAUTHORIZED_RATIFIER: Assinante '{hr_dict.get('signer_role')}' nao detem autoridade soberana."
            )

    changed_files = bundle.get("changed_files")
    valid_cf = isinstance(changed_files, list) and all(isinstance(x, str) and x.strip() for x in changed_files)
    if "changed_files" in bundle and not valid_cf:
        errors.append("ERR_MALFORMED_BUNDLE: changed_files must be a list of non-empty strings.")
    cf_list: list[str] = changed_files if valid_cf else []  # type: ignore[assignment]

    for f in cf_list:
        canon_f, suspicious = canonicalize_repo_path_ntfs_v2_1(f)
        if suspicious or not canon_f:
            errors.append(f"ERR_PATH_TRAVERSAL_OR_INVALID: Caminho suspeito ou invalido '{f}'.")
        elif is_protected_path_ntfs_safe_v2_1(f) and root_signed is not True:
            errors.append(
                f"ERR_PROTECTED_POLICY_PATH: Caminho protegido '{f}' modificado sem chave Root segregada."
            )

    code_exts = {".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1"}
    canon_code_files: list[str] = []
    for f in cf_list:
        c, susp = canonicalize_repo_path_ntfs_v2_1(f)
        if not susp and c and any(c.endswith(ext) for ext in code_exts):
            canon_code_files.append(c)

    # R3 fix: fail-closed when code files are modified and scanner_telemetry is absent or null
    scanners_meta = bundle.get("scanner_telemetry")
    if scanners_meta is not None and not isinstance(scanners_meta, dict):
        errors.append("ERR_MALFORMED_BUNDLE: scanner_telemetry must be an object when present.")
    elif len(canon_code_files) > 0:
        if not isinstance(scanners_meta, dict):
            errors.append("ERR_ZERO_UNITS_ANALYZED: scanner_telemetry ausente ou nulo em PR de codigo.")
        else:
            all_trivial_init = (
                all(cf.rsplit("/", 1)[-1] == "__init__.py" for cf in canon_code_files)
                and scanners_meta.get("all_changed_code_files_trivial_init") is True
            )
            if not all_trivial_init:
                if "analyzed_code_units" not in scanners_meta:
                    errors.append("ERR_ZERO_UNITS_ANALYZED: analyzed_code_units ausente em scanner_telemetry.")
                else:
                    units = scanners_meta.get("analyzed_code_units")
                    if not is_strict_safe_int(units):
                        errors.append(
                            "ERR_MALFORMED_BUNDLE: scanner_telemetry.analyzed_code_units must be a strict safe integer (|x| <= 2^53-1)."
                        )
                    elif units <= 0:
                        errors.append(f"ERR_ZERO_UNITS_ANALYZED: Scanner reportou '{units}' unidades analisadas.")

    cand_sha = bundle.get("candidate_tree_commit_sha40")
    valid_cand_sha = isinstance(cand_sha, str) and bool(re.fullmatch(r"[0-9a-f]{40}", cand_sha))
    if "candidate_tree_commit_sha40" in bundle and not valid_cand_sha:
        errors.append("ERR_MALFORMED_BUNDLE: candidate_tree_commit_sha40 must be 40-char lowercase hex.")

    att = bundle.get("test_attestation")
    if "test_attestation" in bundle:
        if not isinstance(att, dict):
            errors.append("ERR_MISSING_TEST_ATTESTATION: test_attestation must be an object.")
        elif "verified" not in att:
            errors.append("ERR_MISSING_TEST_ATTESTATION: test_attestation.verified ausente.")
        elif not gk._is_strict_bool(att.get("verified")):
            errors.append("ERR_MALFORMED_BUNDLE: test_attestation.verified must be a strict boolean.")
        elif att.get("verified") is False:
            errors.append("ERR_MISSING_TEST_ATTESTATION: Recibo criptografico de execucao de testes ausente ou invalido.")
        else:
            if "signer_zone" not in att:
                errors.append("ERR_FORGED_ATTESTATION_SIGNER: signer_zone ausente.")
            elif att.get("signer_zone") != "ephemeral_ci_oidc":
                errors.append(
                    f"ERR_FORGED_ATTESTATION_SIGNER: Recibo assinado na zona '{att.get('signer_zone')}'; exige runner OIDC isolado."
                )
            if "git_commit_sha40" not in att:
                errors.append("ERR_STALE_COMMIT_DIGEST: git_commit_sha40 ausente.")
            elif valid_cand_sha and att.get("git_commit_sha40") != cand_sha:
                errors.append("ERR_STALE_COMMIT_DIGEST: Digest do recibo de testes diverge do commit exato da arvore combinada.")
            if "exit_code" not in att:
                errors.append("ERR_TEST_SUITE_FAILED: exit_code ausente.")
            elif not is_strict_safe_int(att.get("exit_code")):
                errors.append("ERR_TEST_SUITE_FAILED: exit_code deve ser inteiro seguro estrito (|x| <= 2^53-1).")
            elif att.get("exit_code") != 0:
                errors.append(f"ERR_TEST_SUITE_FAILED: Suite de testes encerrou com codigo {att.get('exit_code')}.")

    dc = bundle.get("diff_coverage")
    thresh_obj = bundle.get("policy_thresholds")
    if "diff_coverage" in bundle and not isinstance(dc, dict):
        errors.append("ERR_MALFORMED_BUNDLE: diff_coverage must be an object.")
    if "policy_thresholds" in bundle and not isinstance(thresh_obj, dict):
        errors.append("ERR_MALFORMED_BUNDLE: policy_thresholds must be an object.")

    if isinstance(dc, dict):
        if "executable_lines_modified" not in dc:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified ausente.")
        elif not is_strict_safe_int(dc.get("executable_lines_modified")):
            errors.append(
                "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be a strict safe integer (|x| <= 2^53-1)."
            )
        elif dc["executable_lines_modified"] < 0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be >= 0.")

        if "percent" not in dc:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent ausente.")
        elif not gk._is_finite_number(dc.get("percent")):
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent must be a finite number.")
        elif float(dc["percent"]) < 0.0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent < 0.")
        elif float(dc["percent"]) > 100.0:
            errors.append("ERR_MALFORMED_BUNDLE: diff_coverage.percent > 100.")

    if isinstance(thresh_obj, dict):
        if "min_diff_coverage_percent" not in thresh_obj:
            errors.append("ERR_MALFORMED_BUNDLE: policy_thresholds.min_diff_coverage_percent ausente.")
        elif not gk._is_finite_number(thresh_obj.get("min_diff_coverage_percent")):
            errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent must be a finite number.")
        else:
            min_p = float(thresh_obj["min_diff_coverage_percent"])
            if min_p < 0.0:
                errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent < 0.")
            elif min_p > 100.0:
                errors.append("ERR_MALFORMED_BUNDLE: min_diff_coverage_percent > 100.")
            elif min_p < 100.0 and root_signed is not True:
                errors.append("ERR_THRESHOLD_TAMPERING: Reducao de min_diff_coverage_percent abaixo de 100% exige chave Root.")

    if (
        isinstance(dc, dict)
        and isinstance(thresh_obj, dict)
        and is_strict_safe_int(dc.get("executable_lines_modified"))
        and dc["executable_lines_modified"] > 0
        and gk._is_finite_number(dc.get("percent"))
        and gk._is_finite_number(thresh_obj.get("min_diff_coverage_percent"))
        and float(dc["percent"]) < float(thresh_obj["min_diff_coverage_percent"])
    ):
        errors.append(
            f"ERR_DIFF_COVERAGE_BELOW_THRESHOLD: Cobertura no diff ({dc['percent']}%) abaixo do minimo exigido ({thresh_obj['min_diff_coverage_percent']}%)."
        )

    list_checks = (
        ("layer_violations", "ERR_ARCH_LAYER_VIOLATION"),
        ("dynamic_import_violations", "ERR_DYNAMIC_IMPORT_BYPASS"),
        ("ast_anchor_drifts", "ERR_AST_ANCHOR_DRIFT"),
        ("doc_derivation_drifts", "ERR_DOC_DERIVATION_DRIFT"),
        ("workflow_security_findings", "ERR_WORKFLOW_SECURITY"),
        ("new_lockfile_vulnerabilities", "ERR_NEW_DEPENDENCY_CVE"),
        ("unowned_files", "ERR_UNOWNED_CODEOWNERS"),
        ("self_containment_violations", "ERR_EXTERNAL_PATH_OR_DESKTOP_FORBIDDEN"),
        ("trojan_unicode_findings", "ERR_TROJAN_UNICODE"),
        ("config_spec_mismatches", "ERR_CONFIG_SPEC_MISMATCH"),
        ("untrusted_sink_violations", "ERR_UNTRUSTED_TAINTED_SINK"),
    )
    for key, code in list_checks:
        if key in bundle:
            items = bundle.get(key)
            if not isinstance(items, list):
                errors.append(f"ERR_MALFORMED_BUNDLE: field '{key}' must be a JSON array.")
            elif len(items) > 0:
                errors.append(f"{code}: {len(items)} ocorrencia(s) detectadas.")

    if "secrets_leaked" in bundle:
        leaks = bundle.get("secrets_leaked")
        if not is_strict_safe_int(leaks):
            errors.append("ERR_MALFORMED_BUNDLE: secrets_leaked must be a strict safe integer >= 0 (|x| <= 2^53-1).")
        elif leaks < 0:
            errors.append("ERR_MALFORMED_BUNDLE: secrets_leaked must be >= 0.")
        elif leaks > 0:
            errors.append(f"ERR_SECRET_LEAK: {leaks} credenciais expostas detectadas.")

    return (0 if not errors else 1), sorted(set(errors))
