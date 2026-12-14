package routing_test

import rego.v1
import data.routing.decision

base := {
	"subject":{"role":"employee","department":"finance","mfa":true,"require_review":false},
	"resource":{"classification":"public","department":"finance","signature_valid":true},
	"operation":"translate","managed_device":true,
	"allowed_models":["internal-llm","@cf/meta/llama-3.3-70b-instruct-fp8-fast"],
	"available":{"cloud":true,"local":true},
	"capabilities":{"output_validation":true,"cloud_no_log":true,"cloud_no_cache":true,"cloud_structured":true,
		"local_structured":true,"local_max_tokens":150,"cloud_max_tokens":80},
	"input_bytes":43,"cost":{"remaining":1000000,"estimate":290000,"attempts":0},
}
internal := object.union(base, {"resource":{"classification":"internal","department":"finance","signature_valid":true},"operation":"summarize"})
decide(changes) := result if {
	ctx := object.union(base, changes)
	result := decision with input as ctx
}
test_cloud_only_within_security_and_budget if {
	d := decision with input as base
	d.route == "cloud"
	d.obligations.validate_output
	d.eligibility.local.security == "ELIGIBLE"
}
test_budget_exhaustion_local_and_risk_unchanged if {
	d := decide({"cost":{"remaining":0,"estimate":290000,"attempts":0}})
	d.route == "local"
	d.reason == "CLOUD_BUDGET_EXHAUSTED"
	d.risk.level == "low"
}
test_cloud_outage_local if {
	d := decide({"available":{"cloud":false,"local":true}})
	d.route == "local"
	d.reason == "CLOUD_UNAVAILABLE"
}
test_neither_available if {
	d := decide({"available":{"cloud":true,"local":false},"cost":{"remaining":0,"estimate":290000,"attempts":0}})
	d.route == "deny"
	d.eligibility.cloud.outcome == "CLOUD_BUDGET_EXHAUSTED"
	d.eligibility.local.outcome == "LOCAL_UNAVAILABLE"
}
test_internal_never_cloud if {
	d := decision with input as internal
	d.route == "local"
	d.eligibility.cloud.security == "ABAC_DENIED"
	d.risk.level == "moderate"
	ctx := object.union(internal,{"available":{"cloud":true,"local":false}})
	blocked := decision with input as ctx
	blocked.route == "deny"
	blocked.risk.level == "moderate"
	blocked.reason == "LOCAL_UNAVAILABLE"
}
test_other_department_denied if {
	ctx := object.union(internal,{"subject":object.union(base.subject,{"department":"engineering"})})
	d := decision with input as ctx
	d.route == "deny"
}
test_closed_classification if {
	every classification in ["confidential","restricted","unrecognized"] {
		d := decide({"resource":{"classification":classification,"department":"finance","signature_valid":true}})
		d.route == "deny"
	}
}
test_trust_denials if {
	decide({"resource":{"classification":"public","department":"finance","signature_valid":false}}).reason == "INVALID_JWS"
	missing := object.union(object.remove(base,{"subject"}), {"subject":object.remove(base.subject,{"mfa"})})
	d := decision with input as missing
	d.reason == "MFA_REQUIRED"
	decide({"managed_device":false}).reason == "MANAGED_DEVICE_REQUIRED"
}
test_obligations_require_review_and_output if {
	decide({"subject":object.union(base.subject,{"require_review":true})}).reason == "REVIEW_REQUIRED"
	decide({"capabilities":object.union(base.capabilities,{"output_validation":false})}).reason == "OBLIGATIONS_UNAVAILABLE"
}
test_models_never_implicitly_granted if {
	d := decide({"allowed_models":["@cf/meta/llama-3.3-70b-instruct-fp8-fast"],"available":{"cloud":false,"local":true}})
	d.route == "deny"
	d.eligibility.local.outcome == "MODEL_NOT_ALLOWED"
}
