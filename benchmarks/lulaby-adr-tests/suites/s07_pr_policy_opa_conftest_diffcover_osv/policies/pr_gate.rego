package pr_gate

import rego.v1

default allow := false

bot_identities := {
	"llm-reviewer",
	"llm-bot",
	"github-actions[bot]",
	"copilot",
	"claude-bot",
	"gemini-bot",
	"antigravity-bot",
}

protected_policy_prefixes := [
	"policies/",
	"capabilities_hermetic.json",
	"CODEOWNERS",
	".github/workflows/",
]

touches_protected_policy_file if {
	some path in input.modified_files
	some prefix in protected_policy_prefixes
	startswith(path, prefix)
}

# Invariant 1: LLM LGTM is advisory telemetry only; human ratification is mandatory.
deny contains msg if {
	input.human_ratified != true
	msg := sprintf(
		"HUMAN_RATIFICATION_REQUIRED: human_ratified is %v (llm_review=%q cannot authorize merge)",
		[input.human_ratified, object.get(input, "llm_review", "NONE")],
	)
}

deny contains msg if {
	input.human_ratified == true
	ratifier := trim_space(object.get(input, "ratified_by", ""))
	ratifier == ""
	msg := "HUMAN_RATIFICATION_MISSING_IDENTITY: ratified_by must identify an accountable human operator"
}

deny contains msg if {
	input.human_ratified == true
	ratifier := lower(trim_space(object.get(input, "ratified_by", "")))
	ratifier in bot_identities
	msg := sprintf("LLM_OR_BOT_SELF_RATIFICATION_FORBIDDEN: %q is a non-human identity", [ratifier])
}

# Invariant 2: Every modified file must have deterministic CODEOWNERS ownership and approval.
deny contains msg if {
	unowned := object.get(input, "codeowners_unowned", [])
	count(unowned) > 0
	msg := sprintf("CODEOWNERS_UNOWNED_FILES: %d file(s) lack ownership: %v", [count(unowned), unowned])
}

deny contains msg if {
	missing_owners := object.get(input, "codeowners_missing_approvals", [])
	count(missing_owners) > 0
	msg := sprintf("CODEOWNERS_MISSING_APPROVALS: required owners have not ratified: %v", [missing_owners])
}

deny contains msg if {
	object.get(input, "codeowners_bom_detected", false) == true
	msg := "CODEOWNERS_UTF8_BOM_DETECTED: UTF-8 BOM corrupts line-1 ownership rules in Conftest and Python codeowners"
}

# Invariant 3: Policy, capabilities, and workflow modifications require offline root-key signature.
deny contains msg if {
	object.get(input, "policy_files_modified_without_root_key", false) == true
	msg := "ROOT_KEY_SIGNATURE_REQUIRED: policy_files_modified_without_root_key flagged true"
}

deny contains msg if {
	touches_protected_policy_file
	object.get(input, "root_key_signed", false) != true
	msg := sprintf("ROOT_KEY_SIGNATURE_REQUIRED: protected policy/gate files modified without root key: %v", [input.modified_files])
}

# Invariant 4: Deterministic test, hunk-level diff coverage, and differential OSV lockfile gates.
deny contains msg if {
	object.get(input, "pytest_exit", 1) != 0
	msg := sprintf("PYTEST_FAILED: pytest exited with %v", [object.get(input, "pytest_exit", 1)])
}

deny contains msg if {
	object.get(input, "diff_cover_xml_exit", 1) != 0
	msg := sprintf(
		"DIFF_COVER_XML_FAILED: Python hunk diff coverage is %v%% (exit %v, required 100%%)",
		[object.get(input, "diff_cover_xml_pct", 0), object.get(input, "diff_cover_xml_exit", 1)],
	)
}

deny contains msg if {
	object.get(input, "has_typescript_changes", false) == true
	object.get(input, "diff_cover_lcov_exit", 1) != 0
	msg := sprintf(
		"DIFF_COVER_LCOV_FAILED: TypeScript hunk diff coverage is %v%% (exit %v, required 100%%)",
		[object.get(input, "diff_cover_lcov_pct", 0), object.get(input, "diff_cover_lcov_exit", 1)],
	)
}

deny contains msg if {
	object.get(input, "osv_exit", 1) != 0
	msg := sprintf(
		"OSV_VULNERABILITIES_DETECTED: osv-scanner exited with %v (new CVEs=%v)",
		[object.get(input, "osv_exit", 1), object.get(input, "osv_new_vulns_count", -1)],
	)
}

deny contains msg if {
	object.get(input, "osv_new_vulns_count", 0) > 0
	msg := sprintf("OSV_DIFFERENTIAL_REGRESSION: PR introduces %d new vulnerability advisories", [input.osv_new_vulns_count])
}

deny contains msg if {
	object.get(input, "lockfile_bom_detected", false) == true
	msg := "LOCKFILE_UTF8_BOM_DETECTED: UTF-8 BOM in lockfile risks silent line-1 CVE bypass in osv-scanner"
}

allow if {
	count(deny) == 0
}
