package routing

import rego.v1

cloud_model := "@cf/meta/llama-3.3-70b-instruct-fp8-fast"
local_model := "internal-llm"
no := {"allow": false, "obligations": {}}

context(model) := {
	"subject": input.subject,
	"resource": input.resource,
	"action": input.operation,
	"environment": {"model": model, "managed_device": input.managed_device},
}

known_class if input.resource.classification in {"public", "internal", "confidential", "restricted"}
safe_context if {
	input.resource.signature_valid == true
	input.subject.role == "employee"
	input.subject.department in {"finance", "engineering"}
	input.subject.mfa == true
	input.managed_device == true
}

# Re-evaluate v3 for each inherited candidate. Never change the route of a v3 permit.
cloud_auth := result if {
	safe_context
	result := data.abac.decision with input as context(cloud_model)
} else := no

local_auth := result if {
	safe_context
	input.resource.classification == "internal"
	result := data.abac.decision with input as context(local_model)
} else := {"allow": true, "obligations": {
	"route": "local", "model": local_model, "max_tokens": 150,
	"validate_output": true, "require_review": input.subject.require_review,
}} if {
	# Explicit v4 grant: trusted public translate to the configured local model.
	safe_context
	input.resource.classification == "public"
	input.operation == "translate"
	is_boolean(input.subject.require_review)
} else := no

# Security and executor capability ceiling, evaluated before operational selection.
cloud_security := "ABAC_DENIED" if not cloud_auth.allow
else := "MODEL_NOT_ALLOWED" if not cloud_model in input.allowed_models
else := "REVIEW_REQUIRED" if cloud_auth.obligations.require_review
else := "OBLIGATIONS_UNAVAILABLE" if {
	not cloud_controls
} else := "ELIGIBLE"

cloud_controls if {
	input.capabilities.output_validation == true
	input.capabilities.cloud_no_log == true
	input.capabilities.cloud_no_cache == true
	input.capabilities.cloud_structured == true
	cloud_auth.obligations.validate_output == true
	cloud_auth.obligations.collect_log == false
	cloud_auth.obligations.skip_cache == true
	cloud_auth.obligations.max_tokens <= input.capabilities.cloud_max_tokens
}

local_security := "ABAC_DENIED" if not local_auth.allow
else := "MODEL_NOT_ALLOWED" if not local_model in input.allowed_models
else := "REVIEW_REQUIRED" if local_auth.obligations.require_review
else := "OBLIGATIONS_UNAVAILABLE" if {
	not local_controls
} else := "ELIGIBLE"

local_controls if {
	input.capabilities.output_validation == true
	input.capabilities.local_structured == true
	local_auth.obligations.validate_output == true
	local_auth.obligations.max_tokens <= input.capabilities.local_max_tokens
}

# Cost cannot participate unless this exact candidate passed security.
cloud_cost := result if {
	cloud_security == "ELIGIBLE"
	c := {
		"gateway": cloud_auth.obligations.gateway, "model": cloud_model,
		"operation": input.operation, "abac": true, "input_bytes": input.input_bytes,
		"max_tokens": cloud_auth.obligations.max_tokens, "max_reserve_nusd": cloud_auth.obligations.max_reserve_nusd,
		"profile": "test", "attempts": input.cost.attempts, "remaining": input.cost.remaining, "reserve": input.cost.estimate,
	}
	result := data.cost.decision with input as c
} else := {"allow": false, "reason": "NOT_ELIGIBLE"}

cloud_reason := cloud_security if cloud_security != "ELIGIBLE"
else := "CLOUD_UNAVAILABLE" if not input.available.cloud
else := "CLOUD_BUDGET_EXHAUSTED" if cloud_cost.reason in {"BUDGET_EXHAUSTED","SESSION_QUOTA"}
else := "CLOUD_COST_POLICY_DENIED" if not cloud_cost.allow
else := "READY"

local_reason := local_security if local_security != "ELIGIBLE"
else := "LOCAL_UNAVAILABLE" if not input.available.local
else := "READY"

selected := {"route": "cloud", "reason": "CLOUD_READY", "grant": cloud_auth} if cloud_reason == "READY"
else := {"route": "local", "reason": "LOCAL_AUTHORIZED", "grant": local_auth} if {
	local_reason == "READY"
	input.resource.classification == "internal"
} else := {"route": "local", "reason": cloud_reason, "grant": local_auth} if local_reason == "READY"
else := {"route": "deny", "reason": deny_reason, "grant": no}

deny_reason := "INVALID_JWS" if not input.resource.signature_valid == true
else := "UNKNOWN_CLASSIFICATION" if not known_class
else := "CLASSIFICATION_DENIED" if input.resource.classification in {"confidential", "restricted"}
else := "MFA_REQUIRED" if not input.subject.mfa == true
else := "MANAGED_DEVICE_REQUIRED" if not input.managed_device == true
else := "SUBJECT_NOT_AUTHORIZED" if not safe_context
else := "REVIEW_REQUIRED" if "REVIEW_REQUIRED" in {cloud_security,local_security}
else := "OBLIGATIONS_UNAVAILABLE" if "OBLIGATIONS_UNAVAILABLE" in {cloud_security,local_security}
else := "LOCAL_UNAVAILABLE" if {
	input.resource.classification == "internal"
	local_reason == "LOCAL_UNAVAILABLE"
} else := "NO_AUTHORIZED_AVAILABLE_ROUTE"

# Match routing.v1 eligibility even when runtime capabilities prevent dispatch.
risk := {"level": "low", "factors": ["VERIFIED_LABEL", "MANAGED_DEVICE", "MFA_VERIFIED", "ABAC_AUTHORIZED"]} if {
	cloud_security in {"ELIGIBLE", "OBLIGATIONS_UNAVAILABLE"}
} else := {"level": "moderate", "factors": ["LOCAL_ONLY_AUTHORIZATION"]} if {
	local_security in {"ELIGIBLE", "OBLIGATIONS_UNAVAILABLE"}
} else := {"level": "high", "factors": ["SECURITY_CONTEXT_NOT_AUTHORIZED"]}

decision := {
	"allow": selected.grant.allow, "route": selected.route, "reason": selected.reason,
	"risk": risk,
	"model": object.get(selected.grant.obligations, "model", null),
	"obligations": selected.grant.obligations,
	"eligibility": {
		"cloud": {"security": cloud_security, "outcome": cloud_reason},
		"local": {"security": local_security, "outcome": local_reason},
	},
	"cost": {"cloud_budget_available": cloud_cost.allow, "estimated_cloud_cost_nusd": input.cost.estimate,
		"cloud_policy": cloud_cost.reason},
}
