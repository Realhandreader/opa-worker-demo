package risk_test

import data.risk
import rego.v1

base := {
	"classification": "public", "pii": false, "new_location": false, "unfamiliar_device": false,
	"mfa_age_minutes": 0, "requests_60s": 1, "exposure_alert": false,
}

score(p) := d if {
	x := object.union(base, p)
	d := risk.decision with input as x
}

test_boundaries if {
	score({}).action == "pass"
	score({"new_location": true, "mfa_age_minutes": 60}).score == 25
	score({"new_location": true, "mfa_age_minutes": 60}).action == "local_only"
	score({"unfamiliar_device": true, "requests_60s": 6}).action == "review"
	score({"unfamiliar_device": true, "requests_60s": 6, "exposure_alert": true}).action == "deny"
}

test_ceiling if {
	d := score({"classification": "internal", "pii": true, "new_location": true, "unfamiliar_device": true, "mfa_age_minutes": 60, "requests_60s": 6, "exposure_alert": true})
	d.score == 100
	d.action == "deny"
}

test_invalid if {
	not risk.decision with input as {}
	not score({"new_location": "yes"})
	not score({"requests_60s": -1})
}
