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

announcement := {
	"subject": fixture.subject,
	"resource": {"classification": "public", "signature_valid": true},
	"action": "translate",
	"environment": {"managed_device": true, "model": "@cf/meta/llama-3.3-70b-instruct-fp8-fast"},
}

test_cloud_obligations if {
	d := decision with input as announcement
	d.allow
	d.obligations.max_tokens == 80
	d.obligations.collect_log == false
	d.obligations.validate_output
	d.obligations.require_review == false
}

test_review if {
	d := decision with input as announcement with input.subject.require_review as true
	d.allow
	d.obligations.require_review
}

test_local_obligations if {
	d := decision with input as fixture
	d.allow
	d.obligations.route == "local"
	d.obligations.max_tokens == 150
}

test_invalid_review if {
	not decision.allow with input as announcement with input.subject.require_review as "false"
}

test_deny_has_no_obligations if {
	decision == {"allow": false, "obligations": {}} with input as announcement with input.subject.mfa as false
}
