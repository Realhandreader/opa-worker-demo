package abac

import rego.v1

default allow := false

trusted_context if {
	input.subject.role == "employee"
	input.subject.mfa == true
	input.environment.managed_device == true
	input.resource.signature_valid == true
}

allow if {
	trusted_context
	input.resource.classification == "public"
	input.action == "translate"
	input.environment.model == "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
}

allow if {
	trusted_context
	input.resource.classification == "internal"
	input.action == "summarize"
	input.environment.model == "internal-llm"
	input.subject.department in {"finance", "engineering"}
	input.subject.department == input.resource.department
}

# v3 preserves the v2 predicate. A permit is conditional on every obligation.
default decision := {"allow": false, "obligations": {}}

decision := {"allow": true, "obligations": {
	"route": "cloud",
	"model": input.environment.model,
	"gateway": "demo-budget-gateway",
	"max_tokens": 80,
	"max_reserve_nusd": 300000,
	"collect_log": false,
	"skip_cache": true,
	"validate_output": true,
	"require_review": review,
}} if {
	allow
	input.action == "translate"
	review := object.get(input.subject, "require_review", false)
	is_boolean(review)
}

decision := {"allow": true, "obligations": {
	"route": "local",
	"model": "internal-llm",
	"max_tokens": 150,
	"validate_output": true,
	"require_review": review,
}} if {
	allow
	input.action == "summarize"
	review := object.get(input.subject, "require_review", false)
	is_boolean(review)
}
