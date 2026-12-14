package cloud_route

import data.abac
import rego.v1

# v4. Runtime state comes from the executor, never from a request body.
default eligible_cloud := false

default eligible_local := false

default review_clear := false

review_clear if object.get(input.subject, "require_review", false) == false

eligible_cloud if {
	abac.allow
	input.action == "translate"
	review_clear
}

# Explicit independent authorization of the public translation on internal-llm.
eligible_local if {
	abac.trusted_context
	input.action == "translate"
	input.resource.classification == "public"
	input.environment.local_model == "internal-llm"
	review_clear
}

eligible_local if {
	input.action == "summarize"
	input.environment.local_model == "internal-llm"
	abac.allow
	review_clear
}

valid_state if {
	is_boolean(input.state.cloud_available)
	is_boolean(input.state.local_available)
	is_boolean(input.state.budget_available)
	is_boolean(input.state.output_ready)
}

risk := "low" if {
	eligible_cloud
} else := "moderate" if {
	eligible_local
} else := "high"

choice := ["deny", "INVALID_STATE"] if {
	not valid_state
} else := ["deny", "REVIEW_REQUIRED"] if {
	not review_clear
} else := ["deny", "POLICY_DENIED"] if {
	not eligible_cloud
	not eligible_local
} else := ["deny", "OUTPUT_UNAVAILABLE"] if {
	not input.state.output_ready
} else := ["cloud", "CLOUD_APPROVED"] if {
	eligible_cloud
	input.state.cloud_available
	input.state.budget_available
} else := ["local", "LOCAL_ONLY"] if {
	eligible_local
	input.state.local_available
	not eligible_cloud
} else := ["local", "CLOUD_UNAVAILABLE"] if {
	eligible_local
	input.state.local_available
	not input.state.cloud_available
} else := ["local", "CLOUD_BUDGET_EXHAUSTED"] if {
	eligible_local
	input.state.local_available
	not input.state.budget_available
} else := ["deny", "NO_AVAILABLE_ROUTE"]

obligations := abac.decision.obligations if {
	choice[0] == "cloud"
} else := {"route": "local", "model": "internal-llm", "max_tokens": 150, "validate_output": true, "require_review": false} if {
	choice[0] == "local"
} else := {}

decision := {
	"version": "routing.v1",
	"allow": choice[0] != "deny",
	"route": choice[0],
	"reason": choice[1],
	"risk": {"level": risk},
	"eligible": {"cloud": eligible_cloud, "local": eligible_local},
	"obligations": obligations,
}
