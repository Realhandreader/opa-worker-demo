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
