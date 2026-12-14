package output

import rego.v1

sample := {"operation": "translate", "audience": "employee", "destination": "terminal", "checks": {
	"size_valid": true, "schema_valid": true, "dlp_clear": true, "facts_preserved": true,
	"links_clear": true, "terminal_safe": true,
}}

test_valid if {
	allow with input as sample
}

test_no_evidence if {
	not allow with input as sample with input.checks as {}
}

test_deny_changed_fact if {
	not allow with input as sample with input.checks.facts_preserved as false
}

test_unknown_destination if {
	not allow with input as sample with input.destination as "email"
}
