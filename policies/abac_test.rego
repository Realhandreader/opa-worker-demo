package abac

import rego.v1

fixture := {
	"subject": {"role": "employee", "department": "finance", "mfa": true},
	"resource": {"classification": "internal", "department": "finance", "signature_valid": true},
	"action": "summarize",
	"environment": {"managed_device": true, "model": "internal-llm"},
}

test_same_department if {
	allow with input as fixture
}

test_empty_department if {
	not allow with input as fixture with input.subject.department as "" with input.resource.department as ""
}

test_reject_string_mfa if {
	not allow with input as fixture with input.subject.mfa as "true"
}

test_missing_context if {
	not allow with input as {"resource": {"classification": "public"}}
}

test_confidential if {
	not allow with input as fixture with input.resource.classification as "confidential"
}
