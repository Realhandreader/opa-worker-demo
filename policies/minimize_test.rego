package minimize_test

import data.minimize
import rego.v1

base := {
	"document_id": "registration", "operation": "translate", "classification": "internal",
	"subject": {"role": "employee", "department": "finance", "mfa": true, "require_review": false},
	"department": "finance", "managed_device": true, "target": "announcement", "target_class": "public",
	"target_sha256": "c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84", "projection_matches": true,
}

test_minimal_projection if {
	minimize.allow with input as base
}

test_no_implicit_reclassification if {
	every change in [
		{"department": "engineering"}, {"target_sha256": "other"}, {"classification": "restricted"},
		{"operation": "summarize"}, {"projection_matches": false}, {"target_class": "internal"},
		{"document_id": "brief"}, {"subject": {"mfa": false}}, {"managed_device": false},
	] {
		modified := object.union(base, change)
		not minimize.allow with input as modified
	}
}
