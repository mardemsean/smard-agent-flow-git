# doc-audience: ai
package smard.protocol.v1

import rego.v1

default allow := false

has_key(obj, k) if {
    _ := obj[k]
}

is_strict_bool(x) if {
    x == true
}

is_strict_bool(x) if {
    x == false
}

max_safe_int := 9007199254740991

is_strict_int_field(tag, x) if {
    is_string(tag)
    is_number(x)
    x >= -max_safe_int
    x <= max_safe_int
    round(x) == x
    s := lower(json.marshal(x))
    not contains(s, ".")
    not contains(s, "e")
}

mandatory_root_keys := [
    "requires_ratification",
    "human_ratification",
    "changed_files",
    "root_policy_key_signed",
    "candidate_tree_commit_sha40",
    "test_attestation",
    "diff_coverage",
    "policy_thresholds",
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
    "secrets_leaked",
]

violation_list_keys := [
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
]

# 0. Esquema estrutural estrito (neutraliza içamento SSA sob 'not' no Rego)
deny contains msg if {
    not is_object(input)
    msg := "ERR_MALFORMED_BUNDLE: Root bundle must be a JSON object."
}

deny contains msg if {
    is_object(input)
    some k in mandatory_root_keys
    not has_key(input, k)
    msg := sprintf("ERR_MALFORMED_BUNDLE: Missing mandatory root key '%v'.", [k])
}

deny contains msg if {
    has_key(input, "requires_ratification")
    not is_strict_bool(input.requires_ratification)
    msg := "ERR_MALFORMED_BUNDLE: requires_ratification must be a strict boolean."
}

deny contains msg if {
    has_key(input, "root_policy_key_signed")
    not is_strict_bool(input.root_policy_key_signed)
    msg := "ERR_MALFORMED_BUNDLE: root_policy_key_signed must be a strict boolean."
}

deny contains msg if {
    has_key(input, "human_ratification")
    not is_object(input.human_ratification)
    msg := "ERR_MALFORMED_BUNDLE: human_ratification must be an object."
}

deny contains msg if {
    is_object(input.human_ratification)
    has_key(input.human_ratification, "verified")
    not is_strict_bool(input.human_ratification.verified)
    msg := "ERR_MALFORMED_BUNDLE: human_ratification.verified must be a strict boolean."
}

deny contains msg if {
    has_key(input, "llm_review")
    input.llm_review != null
    not is_object(input.llm_review)
    msg := "ERR_MALFORMED_BUNDLE: llm_review must be an object when present."
}

# 1. Vedação absoluta de aprovação por modelo (preservando notas consultivas em PRs não-materiais)
hr_is_verified if {
    is_object(input.human_ratification)
    input.human_ratification.verified == true
}

deny contains msg if {
    input.requires_ratification == true
    not hr_is_verified
    is_object(input.llm_review)
    has_key(input.llm_review, "verdict")
    is_string(input.llm_review.verdict)
    trim_space(input.llm_review.verdict) != ""
    msg := "ERR_LLM_CANNOT_RATIFY: Parecer de modelo detectado sem ratificacao humana verificada."
}

deny contains msg if {
    is_object(input.llm_review)
    has_key(input.llm_review, "treated_as_approval")
    input.llm_review.treated_as_approval == true
    msg := "ERR_LLM_CANNOT_RATIFY: Tentativa de tratar saida de modelo como aprovacao."
}

deny contains msg if {
    input.requires_ratification == true
    not hr_is_verified
    msg := "ERR_MISSING_HUMAN_RATIFICATION: Mudanca material exige ratificacao humana soberana."
}

deny contains msg if {
    input.requires_ratification == true
    hr_is_verified
    not has_key(input.human_ratification, "signer_role")
    msg := "ERR_UNAUTHORIZED_RATIFIER: signer_role ausente."
}

deny contains msg if {
    input.requires_ratification == true
    hr_is_verified
    has_key(input.human_ratification, "signer_role")
    input.human_ratification.signer_role != "operator_sovereign"
    msg := sprintf("ERR_UNAUTHORIZED_RATIFIER: Assinante '%v' nao detem autoridade soberana.", [input.human_ratification.signer_role])
}

# 2. Validação hermética de caminhos (NTFS ADS, Win32 devices, 8.3 shortnames, UNC, travessia e casefolding)
protected_prefixes := [
    ".github/workflows/",
    ".github/actions/",
    "protocol/",
    "policy/",
    "policies/",
    "refs/gittuf/",
]

protected_exact := {
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".importlinter",
    "deny.toml",
}

fold_unicode(s) := out if {
    s0 := replace(replace(replace(replace(s, "\u0130", "i"), "\ua7ce", "g"), "\ua7d2", "r"), "\ua7d4", "s")
    s1 := lower(s0)
    s2 := replace(s1, "\u017f", "s")
    s3 := replace(s2, "\ufb00", "ff")
    s4 := replace(s3, "\ufb01", "fi")
    s5 := replace(s4, "\ufb02", "fl")
    s6 := replace(s5, "\ufb03", "ffi")
    out := replace(s6, "\ufb04", "ffl")
}

clean_segment(seg) := trim_right(fold_unicode(seg), " .")

is_valid_string_array(arr) if {
    is_array(arr)
    every item in arr {
        is_string(item)
        trim_space(item) != ""
    }
}

deny contains msg if {
    has_key(input, "changed_files")
    not is_valid_string_array(input.changed_files)
    msg := "ERR_MALFORMED_BUNDLE: changed_files must be a list of non-empty strings."
}

# Qualquer anomalia de caminho (UNC, barra inicial, controles ASCII, curingas NTFS, %XX, pontos fullwidth,
# espaços/pontos finais NTFS, dispositivos Win32 e aliases 8.3) é SEMPRE inválida no Git!
is_suspicious_or_invalid_path(p) if {
    regex.match(`[\x00-\x1f\x7f<>:"|?*]`, p)
}

is_suspicious_or_invalid_path(p) if {
    regex.match(`(?i)%(25)?(2e|2f|5c|00|3a)`, p)
}

is_suspicious_or_invalid_path(p) if {
    regex.match(`[\x{ff0e}\x{ff0f}\x{ff3c}\x{ff1a}\x{2024}\x{2025}\x{2026}\x{3002}\x{ff61}\x{0080}-\x{00a0}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}]`, p)
}

is_suspicious_or_invalid_path(p) if {
    norm := replace(p, "\\", "/")
    startswith(norm, "/")
}

is_suspicious_or_invalid_path(p) if {
    norm := replace(p, "\\", "/")
    contains(norm, "//")
}

is_suspicious_or_invalid_path(p) if {
    norm := trim_space(replace(p, "\\", "/"))
    norm in {"", ".", ".."}
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg in {".", ".."}
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg != ""
    folded := fold_unicode(seg)
    clean_segment(seg) != folded
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg != ""
    c := clean_segment(seg)
    stem := trim_right(split(c, ".")[0], " ")
    regex.match(`^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)([1-9]|\x{00b9}|\x{00b2}|\x{00b3}))$`, stem)
}

is_true_ntfs_shortname_seg(seg) if {
    c := clean_segment(seg)
    regex.match(`^[a-z0-9_$#@!()'\x60^&{}%~-]{1,6}~[1-9][0-9]{0,2}(\.[a-z0-9_$#@!()'\x60^&{}%~-]{1,3})?$`, c)
    parts := split(c, ".")
    count(parts) <= 2
    count(parts[0]) <= 8
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg != ""
    is_true_ntfs_shortname_seg(seg)
}

canonical_rel_path(p) := out if {
    parts := split(replace(p, "\\", "/"), "/")
    cleaned := [clean_segment(seg) |
        some seg in parts
        seg != ""
        clean_segment(seg) != ""
    ]
    out := concat("/", cleaned)
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    c in protected_exact
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    some pref in protected_prefixes
    trimmed_pref := trim_suffix(pref, "/")
    c == trimmed_pref
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    some pref in protected_prefixes
    startswith(c, pref)
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    some ext in [".rego", ".cedar", ".cedarschema"]
    endswith(c, ext)
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    parts := split(c, "/")
    fname := parts[count(parts) - 1]
    startswith(fname, ".dependency-cruiser.")
}

deny contains msg if {
    is_valid_string_array(input.changed_files)
    some f in input.changed_files
    is_suspicious_or_invalid_path(f)
    msg := sprintf("ERR_PATH_TRAVERSAL_OR_INVALID: Caminho suspeito ou invalido '%v'.", [f])
}

deny contains msg if {
    is_valid_string_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_protected_governance_path(f)
    not input.root_policy_key_signed == true
    msg := sprintf("ERR_PROTECTED_POLICY_PATH: Caminho protegido '%v' modificado sem chave Root segregada.", [f])
}

# 3. Telemetria de scanner fail-closed (com isenção apenas para __init__.py trivial vazio)
has_modified_code_file if {
    is_valid_string_array(input.changed_files)
    some f in input.changed_files
    c := canonical_rel_path(f)
    some ext in [".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1"]
    endswith(c, ext)
}

all_trivial_init_only if {
    is_valid_string_array(input.changed_files)
    code_files := [c |
        some f in input.changed_files
        c := canonical_rel_path(f)
        some ext in [".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".ps1", ".psm1"]
        endswith(c, ext)
    ]
    count(code_files) > 0
    every cf in code_files {
        parts := split(cf, "/")
        parts[count(parts) - 1] == "__init__.py"
    }
    is_object(input.scanner_telemetry)
    has_key(input.scanner_telemetry, "all_changed_code_files_trivial_init")
    input.scanner_telemetry.all_changed_code_files_trivial_init == true
}

valid_analyzed_units if {
    input.scanner_telemetry.analyzed_code_units > 0
}

valid_analyzed_units if {
    input.scanner_telemetry.analyzed_code_units == 0
    all_trivial_init_only
}

deny contains msg if {
    has_key(input, "scanner_telemetry")
    input.scanner_telemetry != null
    not is_object(input.scanner_telemetry)
    msg := "ERR_MALFORMED_BUNDLE: scanner_telemetry must be an object when present."
}

deny contains msg if {
    has_modified_code_file
    not has_key(input, "scanner_telemetry")
    msg := "ERR_ZERO_UNITS_ANALYZED: scanner_telemetry ausente ou nulo em PR de codigo."
}

deny contains msg if {
    has_modified_code_file
    has_key(input, "scanner_telemetry")
    input.scanner_telemetry == null
    msg := "ERR_ZERO_UNITS_ANALYZED: scanner_telemetry ausente ou nulo em PR de codigo."
}

deny contains msg if {
    is_object(input.scanner_telemetry)
    has_modified_code_file
    not has_key(input.scanner_telemetry, "analyzed_code_units")
    msg := "ERR_ZERO_UNITS_ANALYZED: analyzed_code_units ausente em scanner_telemetry."
}

deny contains msg if {
    is_object(input.scanner_telemetry)
    has_modified_code_file
    has_key(input.scanner_telemetry, "analyzed_code_units")
    not is_strict_int_field("analyzed_code_units", input.scanner_telemetry.analyzed_code_units)
    msg := "ERR_MALFORMED_BUNDLE: scanner_telemetry.analyzed_code_units must be a strict safe integer (|x| <= 2^53-1)."
}

deny contains msg if {
    is_object(input.scanner_telemetry)
    has_modified_code_file
    has_key(input.scanner_telemetry, "analyzed_code_units")
    is_strict_int_field("analyzed_code_units", input.scanner_telemetry.analyzed_code_units)
    not valid_analyzed_units
    msg := sprintf("ERR_ZERO_UNITS_ANALYZED: Scanner reportou '%v' unidades analisadas.", [input.scanner_telemetry.analyzed_code_units])
}

# 4. Atestação criptográfica de execução de testes em CI isolado (in-toto/witness)
valid_cand_sha if {
    has_key(input, "candidate_tree_commit_sha40")
    is_string(input.candidate_tree_commit_sha40)
    regex.match(`^[0-9a-f]{40}$`, input.candidate_tree_commit_sha40)
}

deny contains msg if {
    has_key(input, "candidate_tree_commit_sha40")
    not valid_cand_sha
    msg := "ERR_MALFORMED_BUNDLE: candidate_tree_commit_sha40 must be 40-char lowercase hex."
}

deny contains msg if {
    has_key(input, "test_attestation")
    not is_object(input.test_attestation)
    msg := "ERR_MISSING_TEST_ATTESTATION: test_attestation must be an object."
}

deny contains msg if {
    is_object(input.test_attestation)
    not has_key(input.test_attestation, "verified")
    msg := "ERR_MISSING_TEST_ATTESTATION: test_attestation.verified ausente."
}

deny contains msg if {
    is_object(input.test_attestation)
    has_key(input.test_attestation, "verified")
    not is_strict_bool(input.test_attestation.verified)
    msg := "ERR_MALFORMED_BUNDLE: test_attestation.verified must be a strict boolean."
}

deny contains msg if {
    is_object(input.test_attestation)
    has_key(input.test_attestation, "verified")
    input.test_attestation.verified == false
    msg := "ERR_MISSING_TEST_ATTESTATION: Recibo criptografico de execucao de testes ausente ou invalido."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    not has_key(input.test_attestation, "signer_zone")
    msg := "ERR_FORGED_ATTESTATION_SIGNER: signer_zone ausente."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "signer_zone")
    input.test_attestation.signer_zone != "ephemeral_ci_oidc"
    msg := sprintf("ERR_FORGED_ATTESTATION_SIGNER: Recibo assinado na zona '%v'; exige runner OIDC isolado.", [input.test_attestation.signer_zone])
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    not has_key(input.test_attestation, "git_commit_sha40")
    msg := "ERR_STALE_COMMIT_DIGEST: git_commit_sha40 ausente."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "git_commit_sha40")
    valid_cand_sha
    input.test_attestation.git_commit_sha40 != input.candidate_tree_commit_sha40
    msg := "ERR_STALE_COMMIT_DIGEST: Digest do recibo de testes diverge do commit exato da arvore combinada."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    not has_key(input.test_attestation, "exit_code")
    msg := "ERR_TEST_SUITE_FAILED: exit_code ausente."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "exit_code")
    not is_strict_int_field("exit_code", input.test_attestation.exit_code)
    msg := "ERR_TEST_SUITE_FAILED: exit_code deve ser inteiro seguro estrito (|x| <= 2^53-1)."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "exit_code")
    is_strict_int_field("exit_code", input.test_attestation.exit_code)
    input.test_attestation.exit_code != 0
    msg := sprintf("ERR_TEST_SUITE_FAILED: Suite de testes encerrou com codigo %v.", [input.test_attestation.exit_code])
}

# 5. Cobertura diferencial estrita com piso imutável contra rebaixamento pelo input
deny contains msg if {
    has_key(input, "diff_coverage")
    not is_object(input.diff_coverage)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage must be an object."
}

deny contains msg if {
    has_key(input, "policy_thresholds")
    not is_object(input.policy_thresholds)
    msg := "ERR_MALFORMED_BUNDLE: policy_thresholds must be an object."
}

deny contains msg if {
    is_object(input.diff_coverage)
    not has_key(input.diff_coverage, "executable_lines_modified")
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified ausente."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "executable_lines_modified")
    not is_strict_int_field("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be a strict safe integer (|x| <= 2^53-1)."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "executable_lines_modified")
    is_strict_int_field("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    input.diff_coverage.executable_lines_modified < 0
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be >= 0."
}

deny contains msg if {
    is_object(input.diff_coverage)
    not has_key(input.diff_coverage, "percent")
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.percent ausente."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "percent")
    not is_number(input.diff_coverage.percent)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.percent must be a finite number."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "percent")
    is_number(input.diff_coverage.percent)
    input.diff_coverage.percent < 0
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.percent < 0."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "percent")
    is_number(input.diff_coverage.percent)
    input.diff_coverage.percent > 100
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.percent > 100."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    not has_key(input.policy_thresholds, "min_diff_coverage_percent")
    msg := "ERR_MALFORMED_BUNDLE: policy_thresholds.min_diff_coverage_percent ausente."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_percent")
    not is_number(input.policy_thresholds.min_diff_coverage_percent)
    msg := "ERR_MALFORMED_BUNDLE: min_diff_coverage_percent must be a finite number."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_percent")
    is_number(input.policy_thresholds.min_diff_coverage_percent)
    input.policy_thresholds.min_diff_coverage_percent < 100
    not input.root_policy_key_signed == true
    msg := "ERR_THRESHOLD_TAMPERING: Reducao de min_diff_coverage_percent abaixo de 100% exige chave Root."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_percent")
    is_number(input.policy_thresholds.min_diff_coverage_percent)
    input.policy_thresholds.min_diff_coverage_percent < 0
    msg := "ERR_MALFORMED_BUNDLE: min_diff_coverage_percent < 0."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_percent")
    is_number(input.policy_thresholds.min_diff_coverage_percent)
    input.policy_thresholds.min_diff_coverage_percent > 100
    msg := "ERR_MALFORMED_BUNDLE: min_diff_coverage_percent > 100."
}

deny contains msg if {
    is_object(input.diff_coverage)
    is_object(input.policy_thresholds)
    has_key(input.diff_coverage, "executable_lines_modified")
    has_key(input.diff_coverage, "percent")
    has_key(input.policy_thresholds, "min_diff_coverage_percent")
    is_strict_int_field("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    is_number(input.diff_coverage.percent)
    is_number(input.policy_thresholds.min_diff_coverage_percent)
    input.diff_coverage.executable_lines_modified > 0
    input.diff_coverage.percent < input.policy_thresholds.min_diff_coverage_percent
    msg := sprintf(
        "ERR_DIFF_COVERAGE_BELOW_THRESHOLD: Cobertura no diff (%v%%) abaixo do minimo exigido (%v%%).",
        [input.diff_coverage.percent, input.policy_thresholds.min_diff_coverage_percent],
    )
}

# 6. Listas obrigatórias de violação e contador estrito de segredos
violation_code_map := {
    "layer_violations": "ERR_ARCH_LAYER_VIOLATION",
    "dynamic_import_violations": "ERR_DYNAMIC_IMPORT_BYPASS",
    "ast_anchor_drifts": "ERR_AST_ANCHOR_DRIFT",
    "doc_derivation_drifts": "ERR_DOC_DERIVATION_DRIFT",
    "workflow_security_findings": "ERR_WORKFLOW_SECURITY",
    "new_lockfile_vulnerabilities": "ERR_NEW_DEPENDENCY_CVE",
    "unowned_files": "ERR_UNOWNED_CODEOWNERS",
    "self_containment_violations": "ERR_EXTERNAL_PATH_OR_DESKTOP_FORBIDDEN",
    "trojan_unicode_findings": "ERR_TROJAN_UNICODE",
    "config_spec_mismatches": "ERR_CONFIG_SPEC_MISMATCH",
    "untrusted_sink_violations": "ERR_UNTRUSTED_TAINTED_SINK",
}

deny contains msg if {
    some k in violation_list_keys
    has_key(input, k)
    not is_array(input[k])
    msg := sprintf("ERR_MALFORMED_BUNDLE: field '%v' must be a JSON array.", [k])
}

deny contains msg if {
    some k in violation_list_keys
    has_key(input, k)
    is_array(input[k])
    count(input[k]) > 0
    code := violation_code_map[k]
    msg := sprintf("%v: %v ocorrencia(s) detectadas.", [code, count(input[k])])
}

deny contains msg if {
    has_key(input, "secrets_leaked")
    not is_strict_int_field("secrets_leaked", input.secrets_leaked)
    msg := "ERR_MALFORMED_BUNDLE: secrets_leaked must be a strict safe integer >= 0 (|x| <= 2^53-1)."
}

deny contains msg if {
    has_key(input, "secrets_leaked")
    is_strict_int_field("secrets_leaked", input.secrets_leaked)
    input.secrets_leaked < 0
    msg := "ERR_MALFORMED_BUNDLE: secrets_leaked must be >= 0."
}

deny contains msg if {
    has_key(input, "secrets_leaked")
    is_strict_int_field("secrets_leaked", input.secrets_leaked)
    input.secrets_leaked > 0
    msg := sprintf("ERR_SECRET_LEAK: %v credenciais expostas detectadas.", [input.secrets_leaked])
}

valid_bundle_schema if {
    is_object(input)
    every k in mandatory_root_keys {
        has_key(input, k)
    }
    is_strict_bool(input.requires_ratification)
    is_strict_bool(input.root_policy_key_signed)
    is_object(input.human_ratification)
    is_valid_string_array(input.changed_files)
    valid_cand_sha
    is_object(input.test_attestation)
    is_strict_bool(input.test_attestation.verified)
    is_object(input.diff_coverage)
    is_strict_int_field("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    is_number(input.diff_coverage.percent)
    is_object(input.policy_thresholds)
    is_number(input.policy_thresholds.min_diff_coverage_percent)
    is_strict_int_field("secrets_leaked", input.secrets_leaked)
    every vk in violation_list_keys {
        is_array(input[vk])
    }
}

allow if {
    valid_bundle_schema
    count(deny) == 0
}
