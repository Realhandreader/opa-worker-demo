package output

import rego.v1

default allow := false

allow if {
	input.operation in {"translate", "summarize"}
	input.audience == "employee"
	input.destination == "terminal"
	input.checks.size_valid == true
	input.checks.schema_valid == true
	input.checks.dlp_clear == true
	input.checks.facts_preserved == true
	input.checks.links_clear == true
	input.checks.terminal_safe == true
}
