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

max_line_count := 1000000000

max_bps := 10000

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

is_sha40(s) if {
    is_string(s)
    regex.match(`^[0-9a-f]{40}$`, s)
}

is_sha64(s) if {
    is_string(s)
    regex.match(`^[0-9a-f]{64}$`, s)
}

mandatory_root_keys := [
    "bundle_provenance",
    "surface_collectors",
    "requires_ratification",
    "human_ratification",
    "changed_files",
    "scanner_telemetry",
    "scanner_errors",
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

allowed_root_keys := {
    "bundle_provenance",
    "surface_collectors",
    "requires_ratification",
    "human_ratification",
    "llm_review",
    "changed_files",
    "scanner_telemetry",
    "scanner_errors",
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
}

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

required_collector_keys := [
    "python_ast_and_layers",
    "untrusted_sinks",
    "powershell_ast_and_lock",
    "gha_workflows_and_actions",
    "dependency_lockfiles_osv",
    "contracts_openapi_ffi_schemas",
    "doc_derivation_bridge",
    "codeowners_governance",
    "worktree_self_containment",
    "trojan_unicode",
    "secrets_hygiene",
]

always_applicable_collectors := {
    "codeowners_governance",
    "worktree_self_containment",
    "trojan_unicode",
    "secrets_hygiene",
}

allowed_collector_statuses := {
    "executed_clean",
    "executed_with_findings",
    "not_applicable",
    "not_executed_or_failed",
}

code_target_exts := [
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".cjs",
    ".cts",
    ".mts",
    ".rs",
    ".ps1",
    ".psm1",
    ".psd1",
]

# 0. Closed structural schema enforcement & bundle provenance binding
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
    is_object(input)
    some k, _ in input
    not k in allowed_root_keys
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown root key '%v' forbidden.", [k])
}

valid_provenance if {
    is_object(input.bundle_provenance)
    prov := input.bundle_provenance
    every pk in [
        "repository",
        "base_commit_sha40",
        "candidate_commit_sha40",
        "candidate_tree_sha40",
        "policy_manifest_sha256",
        "trusted_verifier_origin",
        "builder_identity",
    ] {
        has_key(prov, pk)
    }
    every k, _ in prov {
        k in {
            "repository",
            "base_commit_sha40",
            "candidate_commit_sha40",
            "candidate_tree_sha40",
            "policy_manifest_sha256",
            "trusted_verifier_origin",
            "builder_identity",
        }
    }
    is_string(prov.repository)
    trim_space(prov.repository) != ""
    is_sha40(prov.base_commit_sha40)
    is_sha40(prov.candidate_commit_sha40)
    is_sha40(prov.candidate_tree_sha40)
    is_sha64(prov.policy_manifest_sha256)
    prov.trusted_verifier_origin in {"protected_base_branch", "pinned_trusted_root"}
    is_string(prov.builder_identity)
    trim_space(prov.builder_identity) != ""
}

deny contains msg if {
    has_key(input, "bundle_provenance")
    not valid_provenance
    msg := "ERR_INVALID_BUNDLE_PROVENANCE: bundle_provenance ausente, malformado ou fora de origem confiavel."
}

deny contains msg if {
    valid_provenance
    valid_cand_sha
    input.bundle_provenance.candidate_commit_sha40 != input.candidate_tree_commit_sha40
    msg := "ERR_COMMIT_BINDING_MISMATCH: bundle_provenance.candidate_commit_sha40 diverge de candidate_tree_commit_sha40."
}

deny contains msg if {
    valid_provenance
    input.bundle_provenance.base_commit_sha40 == input.bundle_provenance.candidate_commit_sha40
    msg := "ERR_EMPTY_PR_RANGE: base_commit_sha40 e identico a candidate_commit_sha40."
}

# 0b. Mandatory surface_collectors provenance & fail-closed status verification (A2)
valid_surface_collectors if {
    is_object(input.surface_collectors)
    sc := input.surface_collectors
    every ck in required_collector_keys {
        has_key(sc, ck)
        is_object(sc[ck])
        has_key(sc[ck], "status")
        has_key(sc[ck], "reason")
        every ek, _ in sc[ck] {
            ek in {"status", "reason"}
        }
        is_string(sc[ck].status)
        sc[ck].status in allowed_collector_statuses
        is_string(sc[ck].reason)
        trim_space(sc[ck].reason) != ""
    }
    every k, _ in sc {
        k in {rk | some rk in required_collector_keys}
    }
}

deny contains msg if {
    has_key(input, "surface_collectors")
    not valid_surface_collectors
    msg := "ERR_MALFORMED_SURFACE_COLLECTORS: surface_collectors ausente, incompleto ou malformado."
}

deny contains msg if {
    valid_surface_collectors
    some ck in required_collector_keys
    input.surface_collectors[ck].status == "not_executed_or_failed"
    msg := sprintf(
        "ERR_COLLECTOR_NOT_EXECUTED_OR_FAILED: Coletor obrigatorio '%v' falhou ou nao executou (%v).",
        [ck, input.surface_collectors[ck].reason],
    )
}

deny contains msg if {
    valid_surface_collectors
    some ck in always_applicable_collectors
    input.surface_collectors[ck].status == "not_applicable"
    msg := sprintf("ERR_MANDATORY_COLLECTOR_MARKED_NOT_APPLICABLE: Coletor global '%v' nao pode declarar not_applicable.", [ck])
}

collector_finding_count("python_ast_and_layers") := count(input.layer_violations) + count(input.dynamic_import_violations) if {
    is_array(input.layer_violations)
    is_array(input.dynamic_import_violations)
}

collector_finding_count("untrusted_sinks") := count(input.untrusted_sink_violations) if {
    is_array(input.untrusted_sink_violations)
}

collector_finding_count("powershell_ast_and_lock") := count(input.ast_anchor_drifts) if {
    is_array(input.ast_anchor_drifts)
}

collector_finding_count("gha_workflows_and_actions") := count(input.workflow_security_findings) if {
    is_array(input.workflow_security_findings)
}

collector_finding_count("dependency_lockfiles_osv") := count(input.new_lockfile_vulnerabilities) if {
    is_array(input.new_lockfile_vulnerabilities)
}

collector_finding_count("contracts_openapi_ffi_schemas") := count(input.config_spec_mismatches) if {
    is_array(input.config_spec_mismatches)
}

collector_finding_count("doc_derivation_bridge") := count(input.doc_derivation_drifts) if {
    is_array(input.doc_derivation_drifts)
}

collector_finding_count("codeowners_governance") := count(input.unowned_files) if {
    is_array(input.unowned_files)
}

collector_finding_count("worktree_self_containment") := count(input.self_containment_violations) if {
    is_array(input.self_containment_violations)
}

collector_finding_count("trojan_unicode") := count(input.trojan_unicode_findings) if {
    is_array(input.trojan_unicode_findings)
}

collector_finding_count("secrets_hygiene") := input.secrets_leaked if {
    is_strict_int_field("secrets_leaked", input.secrets_leaked)
}

deny contains msg if {
    valid_surface_collectors
    some ck in required_collector_keys
    fc := collector_finding_count(ck)
    fc > 0
    input.surface_collectors[ck].status in {"executed_clean", "not_applicable"}
    msg := sprintf(
        "ERR_INCONSISTENT_COLLECTOR_STATUS: Coletor '%v' declarou '%v' apesar de %v violacao(oes).",
        [ck, input.surface_collectors[ck].status, fc],
    )
}

deny contains msg if {
    valid_surface_collectors
    some ck in required_collector_keys
    fc := collector_finding_count(ck)
    fc == 0
    is_array(input.scanner_errors)
    count(input.scanner_errors) == 0
    input.surface_collectors[ck].status == "executed_with_findings"
    msg := sprintf(
        "ERR_INCONSISTENT_COLLECTOR_STATUS: Coletor '%v' declarou 'executed_with_findings' com 0 violacoes.",
        [ck],
    )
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

# 1. Human sovereign ratification & absolute ban on LLM approval
deny contains msg if {
    has_key(input, "human_ratification")
    not is_object(input.human_ratification)
    msg := "ERR_MALFORMED_BUNDLE: human_ratification must be an object."
}

deny contains msg if {
    is_object(input.human_ratification)
    some k, _ in input.human_ratification
    not k in {"verified", "signer_role", "signature_fingerprint_sha256", "signed_manifest_sha256"}
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown key 'human_ratification.%v' forbidden.", [k])
}

deny contains msg if {
    is_object(input.human_ratification)
    not has_key(input.human_ratification, "verified")
    msg := "ERR_MALFORMED_BUNDLE: human_ratification.verified is mandatory."
}

deny contains msg if {
    is_object(input.human_ratification)
    has_key(input.human_ratification, "verified")
    not is_strict_bool(input.human_ratification.verified)
    msg := "ERR_MALFORMED_BUNDLE: human_ratification.verified must be a strict boolean."
}

hr_is_verified if {
    is_object(input.human_ratification)
    input.human_ratification.verified == true
}

deny contains msg if {
    hr_is_verified
    not has_key(input.human_ratification, "signature_fingerprint_sha256")
    msg := "ERR_UNAUTHENTICATED_RATIFICATION: signature_fingerprint_sha256 ausente em human_ratification."
}

deny contains msg if {
    hr_is_verified
    has_key(input.human_ratification, "signature_fingerprint_sha256")
    not is_sha64(input.human_ratification.signature_fingerprint_sha256)
    msg := "ERR_UNAUTHENTICATED_RATIFICATION: signature_fingerprint_sha256 invalido."
}

deny contains msg if {
    hr_is_verified
    not has_key(input.human_ratification, "signed_manifest_sha256")
    msg := "ERR_UNAUTHENTICATED_RATIFICATION: signed_manifest_sha256 ausente em human_ratification."
}

deny contains msg if {
    hr_is_verified
    has_key(input.human_ratification, "signed_manifest_sha256")
    not is_sha64(input.human_ratification.signed_manifest_sha256)
    msg := "ERR_UNAUTHENTICATED_RATIFICATION: signed_manifest_sha256 invalido."
}

deny contains msg if {
    has_key(input, "llm_review")
    input.llm_review != null
    not is_object(input.llm_review)
    msg := "ERR_MALFORMED_BUNDLE: llm_review must be an object or null when present."
}

deny contains msg if {
    is_object(input.llm_review)
    some k, _ in input.llm_review
    not k in {"verdict", "treated_as_approval"}
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown key 'llm_review.%v' forbidden.", [k])
}

deny contains msg if {
    is_object(input.llm_review)
    has_key(input.llm_review, "verdict")
    not is_string(input.llm_review.verdict)
    msg := "ERR_MALFORMED_BUNDLE: llm_review.verdict must be a string when present."
}

deny contains msg if {
    is_object(input.llm_review)
    has_key(input.llm_review, "treated_as_approval")
    not is_strict_bool(input.llm_review.treated_as_approval)
    msg := "ERR_MALFORMED_BUNDLE: llm_review.treated_as_approval must be a strict boolean when present."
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

# 2. Hermetic NTFS/Unicode path validation & collision guard
protected_prefixes := [
    ".github/workflows/",
    ".github/actions/",
    "protocol/",
    "policy/",
    "policies/",
    "refs/gittuf/",
]

protected_exact := {
    ".gitattributes",
    ".gitmodules",
    "capabilities.hermetic.json",
    "capabilities_hermetic.json",
    "codeowners",
    ".github/codeowners",
    "docs/codeowners",
    ".gitlab/codeowners",
    ".gitea/codeowners",
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    ".importlinter",
    "deny.toml",
    "rules.md",
    "methodology.md",
    "agents.md",
    "requirement-zero.md",
    "preflight-adr.md",
}

fold_unicode(s) := out if {
    s_greek := replace(replace(s, "\u03a3", "\u03c3"), "\u03c2", "\u03c3")
    s0 := replace(replace(replace(replace(s_greek, "\u0130", "i"), "\ua7ce", "g"), "\ua7d2", "r"), "\ua7d4", "s")
    s1 := lower(s0)
    s2 := replace(s1, "\u017f", "s")
    s3 := replace(s2, "\ufb00", "ff")
    s4 := replace(s3, "\ufb01", "fi")
    s5 := replace(s4, "\ufb02", "fl")
    s6 := replace(s5, "\ufb03", "ffi")
    out := replace(s6, "\ufb04", "ffl")
}

clean_segment(seg) := trim_right(fold_unicode(seg), " .")

is_valid_changed_files_array(arr) if {
    is_array(arr)
    count(arr) >= 1
    every item in arr {
        is_string(item)
        trim_space(item) != ""
    }
}

deny contains msg if {
    has_key(input, "changed_files")
    not is_valid_changed_files_array(input.changed_files)
    msg := "ERR_MALFORMED_BUNDLE: changed_files must be a non-empty list of non-empty strings."
}

is_suspicious_or_invalid_path(p) if {
    regex.match(`[\x00-\x1f\x7f<>:"|?*]`, p)
}

is_suspicious_or_invalid_path(p) if {
    regex.match(`(?i)%(25)?(2e|2f|5c|00|3a|20|7e)`, p)
}

is_suspicious_or_invalid_path(p) if {
    regex.match(`[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{M}\p{Co}\x{00a0}\x{034f}\x{115f}-\x{1160}\x{1680}\x{17b4}-\x{17b5}\x{180e}\x{2000}-\x{200a}\x{2024}-\x{2026}\x{202f}\x{205f}\x{2800}\x{3000}\x{3002}\x{3164}\x{fb00}-\x{fb06}\x{fe00}-\x{fe0f}\x{ff00}-\x{ffef}\x{fffd}\x{e0000}-\x{e01ef}]`, p)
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
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg in {"", ".", ".."}
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg != ""
    startswith(seg, " ")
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
    regex.match(`^(con|prn|aux|nul|conin\$|conout\$|clock\$|(com|lpt)([0-9]|\x{00b9}|\x{00b2}|\x{00b3}))$`, stem)
}

is_suspicious_or_invalid_path(p) if {
    parts := split(replace(p, "\\", "/"), "/")
    some seg in parts
    seg != ""
    c := clean_segment(seg)
    stem := trim_right(split(c, ".")[0], " ")
    regex.match(`^\$(mft|mftmirr|logfile|volume|attrdef|bitmap|boot|badclus|secure|upcase|extend|quota|objid|reparse)$`, stem)
}

is_true_ntfs_shortname_seg(seg) if {
    c := clean_segment(seg)
    regex.match(`^[a-z0-9_$#@!()'\x60^&{}%~-]{1,6}~[1-9][0-9]{0,5}(\.[a-z0-9_$#@!()'\x60^&{}%~-]{1,3})?$`, c)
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
    fname in {
        ".gitattributes",
        ".gitmodules",
        "capabilities.hermetic.json",
        "capabilities_hermetic.json",
        "requirement-zero.md",
        "preflight-adr.md",
    }
}

is_protected_governance_path(p) if {
    c := canonical_rel_path(p)
    parts := split(c, "/")
    fname := parts[count(parts) - 1]
    startswith(fname, ".dependency-cruiser.")
}

is_normative_ratification_path(p) if {
    is_protected_governance_path(p)
}

is_normative_ratification_path(p) if {
    c := canonical_rel_path(p)
    some pref in ["docs/requirements/", "docs/adr/", "docs/decisions/"]
    startswith(c, pref)
}

deny contains msg if {
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    is_suspicious_or_invalid_path(f)
    msg := sprintf("ERR_PATH_TRAVERSAL_OR_INVALID: Caminho suspeito ou invalido '%v'.", [f])
}

deny contains msg if {
    is_valid_changed_files_array(input.changed_files)
    valid_files := [f | some f in input.changed_files; not is_suspicious_or_invalid_path(f)]
    canon_list := [canonical_rel_path(f) | some f in valid_files]
    canon_set := {c | some c in canon_list}
    count(canon_list) != count(canon_set)
    msg := "ERR_COLLIDING_CHANGED_PATHS: changed_files contem caminhos duplicados ou colidentes no NTFS."
}

deny contains msg if {
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_protected_governance_path(f)
    not input.root_policy_key_signed == true
    msg := sprintf("ERR_PROTECTED_POLICY_PATH: Caminho protegido '%v' modificado sem chave Root segregada.", [f])
}

deny contains msg if {
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_normative_ratification_path(f)
    input.requires_ratification == false
    msg := sprintf("ERR_RATIFICATION_DOWNGRADE_FORBIDDEN: Caminho protegido/normativo '%v' nao pode desativar requires_ratification.", [f])
}

# Diff-triggered collector applicability cross-checks (A2)
deny contains msg if {
    valid_surface_collectors
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    endswith(canonical_rel_path(f), ".py")
    input.surface_collectors.python_ast_and_layers.status == "not_applicable"
    msg := sprintf("ERR_SKIPPED_APPLICABLE_COLLECTOR: python_ast_and_layers marcou not_applicable apesar de '%v'.", [f])
}

deny contains msg if {
    valid_surface_collectors
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    c := canonical_rel_path(f)
    some ext in [".ps1", ".psm1", ".psd1"]
    endswith(c, ext)
    input.surface_collectors.powershell_ast_and_lock.status == "not_applicable"
    msg := sprintf("ERR_SKIPPED_APPLICABLE_COLLECTOR: powershell_ast_and_lock marcou not_applicable apesar de '%v'.", [f])
}

is_gha_surface_path(c) if {
    startswith(c, ".github/workflows/")
    some ext in [".yml", ".yaml"]
    endswith(c, ext)
}

is_gha_surface_path(c) if {
    startswith(c, ".github/actions/")
    some ext in [".yml", ".yaml"]
    endswith(c, ext)
}

is_gha_surface_path(c) if {
    parts := split(c, "/")
    parts[count(parts) - 1] in {"action.yml", "action.yaml"}
}

deny contains msg if {
    valid_surface_collectors
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_gha_surface_path(canonical_rel_path(f))
    input.surface_collectors.gha_workflows_and_actions.status == "not_applicable"
    msg := sprintf("ERR_SKIPPED_APPLICABLE_COLLECTOR: gha_workflows_and_actions marcou not_applicable apesar de '%v'.", [f])
}

is_lockfile_or_manifest_path(c) if {
    parts := split(c, "/")
    fname := parts[count(parts) - 1]
    fname in {
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "cargo.lock",
        "package.json",
        "pyproject.toml",
        "cargo.toml",
    }
}

is_lockfile_or_manifest_path(c) if {
    parts := split(c, "/")
    fname := parts[count(parts) - 1]
    endswith(fname, ".txt")
    some pref in ["requirements", "constraints"]
    startswith(fname, pref)
}

deny contains msg if {
    valid_surface_collectors
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_lockfile_or_manifest_path(canonical_rel_path(f))
    input.surface_collectors.dependency_lockfiles_osv.status == "not_applicable"
    msg := sprintf("ERR_SKIPPED_APPLICABLE_COLLECTOR: dependency_lockfiles_osv marcou not_applicable apesar de '%v'.", [f])
}

is_contract_surface_path(c) if {
    some ext in [".rs", ".pyi", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".cts", ".mts", ".schema.json"]
    endswith(c, ext)
}

is_contract_surface_path(c) if {
    parts := split(c, "/")
    fname := parts[count(parts) - 1]
    startswith(fname, "openapi")
    some ext in [".yml", ".yaml", ".json"]
    endswith(fname, ext)
}

is_contract_surface_path(c) if {
    startswith(c, "protocol/")
    endswith(c, ".json")
}

deny contains msg if {
    valid_surface_collectors
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    is_contract_surface_path(canonical_rel_path(f))
    input.surface_collectors.contracts_openapi_ffi_schemas.status == "not_applicable"
    msg := sprintf("ERR_SKIPPED_APPLICABLE_COLLECTOR: contracts_openapi_ffi_schemas marcou not_applicable apesar de '%v'.", [f])
}

# 3. Scanner telemetry & scanner execution error propagation (fail-closed)
is_valid_violation_array(arr) if {
    is_array(arr)
    every item in arr {
        is_string(item)
        trim_space(item) != ""
    }
}

deny contains msg if {
    has_key(input, "scanner_errors")
    not is_valid_violation_array(input.scanner_errors)
    msg := "ERR_MALFORMED_BUNDLE: scanner_errors must be a JSON array of non-empty strings."
}

deny contains msg if {
    has_key(input, "scanner_errors")
    is_array(input.scanner_errors)
    count(input.scanner_errors) > 0
    msg := sprintf("ERR_SCANNER_EXECUTION_OR_INCOMPLETE: %v falha(s) de scanner ou diagnostico incompleto.", [count(input.scanner_errors)])
}

has_modified_code_file if {
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    c := canonical_rel_path(f)
    some ext in code_target_exts
    endswith(c, ext)
}

all_trivial_init_only if {
    is_valid_changed_files_array(input.changed_files)
    code_files := [c |
        some f in input.changed_files
        not is_suspicious_or_invalid_path(f)
        c := canonical_rel_path(f)
        some ext in code_target_exts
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

valid_scanner_telemetry if {
    is_object(input.scanner_telemetry)
    st := input.scanner_telemetry
    every tk in [
        "enumerated_files",
        "analyzed_files",
        "expected_code_targets",
        "analyzed_code_units",
        "all_changed_code_files_trivial_init",
    ] {
        has_key(st, tk)
    }
    every k, _ in st {
        k in {
            "enumerated_files",
            "analyzed_files",
            "expected_code_targets",
            "analyzed_code_units",
            "all_changed_code_files_trivial_init",
        }
    }
    is_strict_int_field("enumerated_files", st.enumerated_files)
    st.enumerated_files >= 0
    is_strict_int_field("analyzed_files", st.analyzed_files)
    st.analyzed_files >= 0
    st.analyzed_files <= st.enumerated_files
    is_strict_int_field("expected_code_targets", st.expected_code_targets)
    st.expected_code_targets >= 0
    is_strict_int_field("analyzed_code_units", st.analyzed_code_units)
    is_strict_bool(st.all_changed_code_files_trivial_init)
}

deny contains msg if {
    has_key(input, "scanner_telemetry")
    not valid_scanner_telemetry
    msg := "ERR_MALFORMED_BUNDLE: scanner_telemetry malformado ou contadores inconsistentes."
}

deny contains msg if {
    valid_scanner_telemetry
    has_modified_code_file
    not all_trivial_init_only
    input.scanner_telemetry.expected_code_targets <= 0
    msg := "ERR_ZERO_UNITS_ANALYZED: expected_code_targets deve ser >= 1 em PR de codigo."
}

deny contains msg if {
    valid_scanner_telemetry
    has_modified_code_file
    not all_trivial_init_only
    input.scanner_telemetry.analyzed_code_units <= 0
    msg := sprintf("ERR_ZERO_UNITS_ANALYZED: Scanner reportou '%v' unidades analisadas.", [input.scanner_telemetry.analyzed_code_units])
}

deny contains msg if {
    valid_scanner_telemetry
    has_modified_code_file
    not all_trivial_init_only
    input.scanner_telemetry.analyzed_code_units < input.scanner_telemetry.expected_code_targets
    msg := sprintf(
        "ERR_INCOMPLETE_TARGET_COVERAGE: Scanner analisou %v unidades de %v alvos esperados.",
        [input.scanner_telemetry.analyzed_code_units, input.scanner_telemetry.expected_code_targets],
    )
}

# 4. Isolated Zone-2 CI test attestation bound to commit AND candidate tree
valid_cand_sha if {
    has_key(input, "candidate_tree_commit_sha40")
    is_sha40(input.candidate_tree_commit_sha40)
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
    some k, _ in input.test_attestation
    not k in {"verified", "signer_zone", "git_commit_sha40", "tree_sha40", "exit_code", "envelope_sha256"}
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown key 'test_attestation.%v' forbidden.", [k])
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
    not input.test_attestation.signer_zone in {"ephemeral_ci_oidc", "zone2_pinned_ci_key"}
    msg := sprintf("ERR_FORGED_ATTESTATION_SIGNER: Recibo assinado na zona '%v'; exige runner Zona-2 isolado.", [input.test_attestation.signer_zone])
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
    not has_key(input.test_attestation, "tree_sha40")
    msg := "ERR_STALE_TREE_DIGEST: tree_sha40 ausente em test_attestation."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "tree_sha40")
    valid_provenance
    input.test_attestation.tree_sha40 != input.bundle_provenance.candidate_tree_sha40
    msg := "ERR_STALE_TREE_DIGEST: Arvore Git do recibo de testes diverge de candidate_tree_sha40."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    not has_key(input.test_attestation, "envelope_sha256")
    msg := "ERR_MISSING_TEST_ATTESTATION: envelope_sha256 ausente."
}

deny contains msg if {
    is_object(input.test_attestation)
    input.test_attestation.verified == true
    has_key(input.test_attestation, "envelope_sha256")
    not is_sha64(input.test_attestation.envelope_sha256)
    msg := "ERR_MISSING_TEST_ATTESTATION: envelope_sha256 invalido."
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

# 5. Rational Integer Diff Coverage (Exact Cross-Multiplication: ZERO Float Rounding Ambiguity)
valid_line_count(tag, x) if {
    is_strict_int_field(tag, x)
    x >= 0
    x <= max_line_count
}

valid_bps(tag, x) if {
    is_strict_int_field(tag, x)
    x >= 0
    x <= max_bps
}

deny contains msg if {
    has_key(input, "diff_coverage")
    not is_object(input.diff_coverage)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage must be an object."
}

deny contains msg if {
    is_object(input.diff_coverage)
    some k, _ in input.diff_coverage
    not k in {"covered_executable_lines", "executable_lines_modified"}
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown key 'diff_coverage.%v' forbidden.", [k])
}

deny contains msg if {
    is_object(input.diff_coverage)
    not has_key(input.diff_coverage, "covered_executable_lines")
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.covered_executable_lines ausente."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "covered_executable_lines")
    not valid_line_count("covered_executable_lines", input.diff_coverage.covered_executable_lines)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.covered_executable_lines must be a strict integer in [0, 1000000000]."
}

deny contains msg if {
    is_object(input.diff_coverage)
    not has_key(input.diff_coverage, "executable_lines_modified")
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified ausente."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "executable_lines_modified")
    not valid_line_count("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.executable_lines_modified must be a strict integer in [0, 1000000000]."
}

deny contains msg if {
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "covered_executable_lines")
    has_key(input.diff_coverage, "executable_lines_modified")
    valid_line_count("covered_executable_lines", input.diff_coverage.covered_executable_lines)
    valid_line_count("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    input.diff_coverage.covered_executable_lines > input.diff_coverage.executable_lines_modified
    msg := "ERR_MALFORMED_BUNDLE: diff_coverage.covered_executable_lines cannot exceed executable_lines_modified."
}

has_non_test_nontrivial_python_change if {
    is_valid_changed_files_array(input.changed_files)
    some f in input.changed_files
    not is_suspicious_or_invalid_path(f)
    c := canonical_rel_path(f)
    endswith(c, ".py")
    not startswith(c, "tests/")
    parts := split(c, "/")
    parts[count(parts) - 1] != "__init__.py"
}

deny contains msg if {
    has_non_test_nontrivial_python_change
    not all_trivial_init_only
    is_object(input.diff_coverage)
    has_key(input.diff_coverage, "executable_lines_modified")
    valid_line_count("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    input.diff_coverage.executable_lines_modified == 0
    not input.root_policy_key_signed == true
    msg := "ERR_ZERO_DIFF_COVERAGE_ON_CODE_PR: executable_lines_modified=0 em mudanca de codigo Python de producao exige chave Root ou linhas executaveis medidas."
}

deny contains msg if {
    has_key(input, "policy_thresholds")
    not is_object(input.policy_thresholds)
    msg := "ERR_MALFORMED_BUNDLE: policy_thresholds must be an object."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    some k, _ in input.policy_thresholds
    not k in {"min_diff_coverage_bps"}
    msg := sprintf("ERR_UNKNOWN_PROPERTY: Unknown key 'policy_thresholds.%v' forbidden.", [k])
}

deny contains msg if {
    is_object(input.policy_thresholds)
    not has_key(input.policy_thresholds, "min_diff_coverage_bps")
    msg := "ERR_MALFORMED_BUNDLE: policy_thresholds.min_diff_coverage_bps ausente."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_bps")
    not valid_bps("min_diff_coverage_bps", input.policy_thresholds.min_diff_coverage_bps)
    msg := "ERR_MALFORMED_BUNDLE: policy_thresholds.min_diff_coverage_bps must be a strict integer in [0, 10000]."
}

deny contains msg if {
    is_object(input.policy_thresholds)
    has_key(input.policy_thresholds, "min_diff_coverage_bps")
    valid_bps("min_diff_coverage_bps", input.policy_thresholds.min_diff_coverage_bps)
    input.policy_thresholds.min_diff_coverage_bps < max_bps
    not input.root_policy_key_signed == true
    msg := "ERR_THRESHOLD_TAMPERING: Reducao de min_diff_coverage_bps abaixo de 10000 bps (100%) exige chave Root."
}

deny contains msg if {
    is_object(input.diff_coverage)
    is_object(input.policy_thresholds)
    has_key(input.diff_coverage, "covered_executable_lines")
    has_key(input.diff_coverage, "executable_lines_modified")
    has_key(input.policy_thresholds, "min_diff_coverage_bps")
    valid_line_count("covered_executable_lines", input.diff_coverage.covered_executable_lines)
    valid_line_count("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    valid_bps("min_diff_coverage_bps", input.policy_thresholds.min_diff_coverage_bps)
    input.diff_coverage.covered_executable_lines <= input.diff_coverage.executable_lines_modified
    input.diff_coverage.executable_lines_modified > 0
    input.diff_coverage.covered_executable_lines * max_bps < input.diff_coverage.executable_lines_modified * input.policy_thresholds.min_diff_coverage_bps
    msg := sprintf(
        "ERR_DIFF_COVERAGE_BELOW_THRESHOLD: Cobertura racional no diff (%v/%v linhas) abaixo do minimo exigido (%v bps).",
        [
            input.diff_coverage.covered_executable_lines,
            input.diff_coverage.executable_lines_modified,
            input.policy_thresholds.min_diff_coverage_bps,
        ],
    )
}

# 6. Mandatory violation arrays & strict secret counter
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
    not is_valid_violation_array(input[k])
    msg := sprintf("ERR_MALFORMED_BUNDLE: field '%v' must be a JSON array of non-empty strings.", [k])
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
    every k, _ in input {
        k in allowed_root_keys
    }
    valid_provenance
    valid_surface_collectors
    is_strict_bool(input.requires_ratification)
    is_strict_bool(input.root_policy_key_signed)
    is_object(input.human_ratification)
    is_strict_bool(input.human_ratification.verified)
    is_valid_changed_files_array(input.changed_files)
    valid_scanner_telemetry
    is_valid_violation_array(input.scanner_errors)
    valid_cand_sha
    is_object(input.test_attestation)
    is_strict_bool(input.test_attestation.verified)
    is_object(input.diff_coverage)
    valid_line_count("covered_executable_lines", input.diff_coverage.covered_executable_lines)
    valid_line_count("executable_lines_modified", input.diff_coverage.executable_lines_modified)
    input.diff_coverage.covered_executable_lines <= input.diff_coverage.executable_lines_modified
    is_object(input.policy_thresholds)
    valid_bps("min_diff_coverage_bps", input.policy_thresholds.min_diff_coverage_bps)
    is_strict_int_field("secrets_leaked", input.secrets_leaked)
    input.secrets_leaked >= 0
    every vk in violation_list_keys {
        is_valid_violation_array(input[vk])
    }
}

allow if {
    valid_bundle_schema
    count(deny) == 0
}

pass if {
    allow
}

decision := {
    "allow": allow,
    "deny": deny,
}
