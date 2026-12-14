package cost

import rego.v1

# All amounts are integer nano-USD. This policy is only for the lab.
default decision := {"allow": false, "reason": "INVALID_CONTEXT"}

uint(n) if {
	is_number(n)
	n >= 0
	n <= 1000000000
	floor(n) == n
}

attempt_limit := 30 if {
	input.profile == "test"
} else := 10 if {
	object.get(input, "profile", "demo") == "demo"
}

valid if {
	attempt_limit > 0
	input.gateway == "demo-budget-gateway"
	input.model == "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
	input.operation == "translate"
	input.abac == true
	uint(input.input_bytes)
	input.input_bytes > 0
	uint(input.max_tokens)
	input.max_tokens > 0
	uint(input.attempts)
	uint(input.remaining)
	uint(input.max_reserve_nusd)
	input.max_reserve_nusd > 0
	uint(input.reserve)
	input.reserve > 0
}

decision := {"allow": false, "reason": "INPUT_LIMIT"} if {
	valid
	input.input_bytes > 4096
} else := {"allow": false, "reason": "TOKEN_LIMIT"} if {
	valid
	input.max_tokens > 80
} else := {"allow": false, "reason": "RESERVE_LIMIT"} if {
	valid
	input.reserve > input.max_reserve_nusd
} else := {"allow": false, "reason": "SESSION_QUOTA"} if {
	valid
	input.attempts >= attempt_limit
} else := {"allow": false, "reason": "BUDGET_EXHAUSTED"} if {
	valid
	input.reserve > input.remaining
} else := {"allow": true, "reason": "WITHIN_BUDGET"} if {
	valid
}
