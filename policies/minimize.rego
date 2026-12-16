package minimize

import rego.v1

# Only the independently signed public fixture may be selected.
# The internal record itself is never relabeled or sent to either model.
default allow := false

allow if {
	input.document_id == "registration"
	input.operation == "translate"
	input.classification == "internal"
	input.subject.role == "employee"
	input.subject.department in {"finance", "engineering"}
	input.subject.department == input.department
	input.subject.mfa == true
	input.subject.require_review == false
	input.managed_device == true
	input.target == "announcement"
	input.target_class == "public"
	input.target_sha256 == "c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84"
	input.projection_matches == true
}
