package cloud_route

import rego.v1

sample := {
	"subject": {"role": "employee", "department": "finance", "mfa": true},
	"action": "translate",
	"resource": {"classification": "public", "signature_valid": true},
	"environment": {"model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast", "local_model": "internal-llm", "managed_device": true},
	"state": {"cloud_available": true, "local_available": true, "budget_available": true, "output_ready": true},
}

test_priority if {
	decision.route == "cloud" with input as sample
	decision.route == "local" with input as sample with input.state.cloud_available as false
	decision.route == "local" with input as sample with input.state.budget_available as false
	decision.route == "deny" with input as sample with input.state.local_available as false with input.state.budget_available as false
}

test_never_export if {
	every kind in ["internal", "confidential", "restricted", "unknown"] {
		decision.route == "deny" with input as sample with input.resource.classification as kind
	}
}

test_no_downgrade if {
	decision.route == "deny" with input as sample with input.subject.mfa as false
	decision.route == "deny" with input as sample with input.resource.signature_valid as false
	decision.route == "deny" with input as sample with input.subject.require_review as true
	decision.route == "deny" with input as sample with input.environment.managed_device as false
	decision.route == "deny" with input as sample with input.state.output_ready as false
	decision.route == "deny" with input as sample with input.state.budget_available as "yes"
	decision.route == "deny" with input as {}
}

test_internal_summary if {
	ctx := object.union(sample, {"action": "summarize", "resource": {"classification": "internal", "department": "finance"}, "environment": {"model": "internal-llm"}})
	decision.route == "local" with input as ctx
	decision.route == "deny" with input as ctx with input.state.local_available as false
	decision.route == "deny" with input as ctx with input.subject.department as "engineering"
}
