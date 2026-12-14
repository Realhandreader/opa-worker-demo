package cost

import rego.v1

sample := {
	"gateway": "demo-budget-gateway", "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
	"operation": "translate", "abac": true, "input_bytes": 4096, "max_tokens": 80,
	"max_reserve_nusd": 100, "attempts": 9, "remaining": 100, "reserve": 100,
}

test_exact_limits if {
	decision.allow with input as sample
}

test_missing if {
	not decision.allow with input as {}
}

test_reject_unsafe_values if {
	every n in [-1, 1.5, "2", true, null] {
		not decision.allow with input as sample with input.attempts as n
		not decision.allow with input as sample with input.remaining as n
		not decision.allow with input as sample with input.reserve as n
	}
}

test_wrong_scope if {
	not decision.allow with input as sample with input.gateway as "default"
	not decision.allow with input as sample with input.model as "other"
	not decision.allow with input as sample with input.abac as false
	not decision.allow with input as sample with input.operation as "export"
}

test_reject_zero if {
	not decision.allow with input as sample with input.max_tokens as 0
	not decision.allow with input as sample with input.input_bytes as 0
	not decision.allow with input as sample with input.reserve as 0
}

test_input_limit if {
	decision.reason == "INPUT_LIMIT" with input as sample with input.input_bytes as 4097
}

test_output_limit if {
	decision.reason == "TOKEN_LIMIT" with input as sample with input.max_tokens as 81
}

test_session if {
	decision.reason == "SESSION_QUOTA" with input as sample with input.attempts as 10
}

test_spend if {
	decision.reason == "BUDGET_EXHAUSTED" with input as sample with input.remaining as 99
}

test_reserve_obligation if {
	decision.reason == "RESERVE_LIMIT" with input as sample with input.max_reserve_nusd as 99
}

test_live_attempts if {
	decision.allow with input as sample with input.profile as "test" with input.attempts as 29
	decision.reason == "SESSION_QUOTA" with input as sample with input.profile as "test" with input.attempts as 30
	not decision.allow with input as sample with input.profile as "invalid"
}
