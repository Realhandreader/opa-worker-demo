package risk

import rego.v1

# Contextual restrictions only. ABAC, model grants and cost still apply.
valid if {
	input.classification in {"public", "internal", "confidential", "restricted"}
	is_boolean(input.pii)
	is_boolean(input.new_location)
	is_boolean(input.unfamiliar_device)
	is_boolean(input.exposure_alert)
	every n in [input.mfa_age_minutes, input.requests_60s] {
		is_number(n)
		n >= 0
		floor(n) == n
	}
}

points(enabled, weight) := weight if enabled

else := 0

factors := {
	"internal": points(input.classification == "internal", 20),
	"pii": points(input.pii, 30),
	"new_location": points(input.new_location, 15),
	"unfamiliar_device": points(input.unfamiliar_device, 20),
	"stale_mfa": points(input.mfa_age_minutes >= 60, 10),
	"burst": points(input.requests_60s >= 6, 30),
	"exposure_alert": points(input.exposure_alert, 25),
}

score := min({100, sum([v | some _, v in factors])})
action := "deny" if score >= 75

else := "review" if score >= 50

else := "local_only" if score >= 25

else := "pass"

decision := {"score": score, "action": action, "factors": factors} if valid
