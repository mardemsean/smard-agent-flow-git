// SMard Deterministic Protocol v1.0 — Cedar Policy Gate (Lean-4-verified semantics)
// Validated statically against smard_pr_gate.cedarschema with zero warnings.

@id("permit-verified-clean-bundle")
permit(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.path_audit.changed_files_count >= 0 &&
  !context.path_audit.has_suspicious_or_invalid_path &&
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

@id("forbid-llm-treated-as-approval")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context has llm_review &&
  context.llm_review.treated_as_approval
};

@id("forbid-llm-verdict-without-human-ratification")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.requires_ratification &&
  !(context has human_ratification && context.human_ratification.verified) &&
  context has llm_review &&
  context.llm_review.has_nonempty_verdict
};

@id("forbid-missing-or-unauthorized-human-ratification")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.requires_ratification &&
  !(
    context has human_ratification &&
    context.human_ratification.verified &&
    context.human_ratification has signer_role &&
    context.human_ratification.signer_role == "operator_sovereign"
  )
};

@id("forbid-protected-governance-path-without-root-key")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.path_audit.has_protected_governance_path &&
  !context.root_policy_key_signed
};

@id("forbid-zero-units-analyzed-on-code-pr")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.path_audit.has_modified_code_file &&
  !(
    context.path_audit.all_code_files_init_py &&
    (
      context.diff_coverage.executable_lines_modified == 0 ||
      (
        context has scanner_telemetry &&
        context.scanner_telemetry has all_changed_code_files_trivial_init &&
        context.scanner_telemetry.all_changed_code_files_trivial_init
      )
    ) &&
    context has scanner_telemetry &&
    context.scanner_telemetry has analyzed_code_units &&
    context.scanner_telemetry.analyzed_code_units >= 0
  ) &&
  !(
    context has scanner_telemetry &&
    context.scanner_telemetry has analyzed_code_units &&
    context.scanner_telemetry.analyzed_code_units > 0
  )
};

@id("forbid-threshold-tampering-without-root-key")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  !context.root_policy_key_signed &&
  context.policy_thresholds.min_diff_coverage_percent.lessThan(
    context.policy_thresholds.unprivileged_floor_percent
  )
};

@id("forbid-diff-coverage-below-threshold")
forbid(
  principal,
  action == SmardGate::Action::"merge",
  resource
)
when {
  context.diff_coverage.executable_lines_modified > 0 &&
  context.diff_coverage.percent.lessThan(context.policy_thresholds.min_diff_coverage_percent)
};
