package demo.routing

import rego.v1

default decision := {"route": "deny", "reason": "unverified_label"}

decision := {"route": "local", "reason": "local_only_in_context"} if {
	valid_labels
	"local_only" in input.labels
}

decision := {"route": "cloud", "reason": "all_documents_public"} if {
	valid_labels
	every label in input.labels {
		label == "public"
	}
}

valid_labels if {
	is_array(input.labels)
	count(input.labels) > 0
	count(input.labels) <= 8
	every label in input.labels {
		label in {"public", "local_only"}
	}
}
