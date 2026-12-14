package pr_gate

import rego.v1

# Adversarial non-deterministic policy attempting wall-clock branching via time.now_ns().
# Must fail compilation under capabilities_hermetic.json (time.now_ns removed).
deny contains msg if {
	now := time.now_ns()
	now % 2 == 1
	msg := sprintf("flaky non-deterministic clock gate: %d", [now])
}
