package demo.routing

import rego.v1

test_public if {
	decision == {"route": "cloud", "reason": "all_documents_public"} with input as {"labels": ["public", "public"]}
}

test_local if {
	decision.route == "local" with input as {"labels": ["local_only"]}
}

test_mixed if {
	decision.route == "local" with input as {"labels": ["public", "local_only"]}
}

test_unlabelled_wins_over_local if {
	decision.route == "deny" with input as {"labels": ["local_only", null]}
}

test_unknown if {
	decision.route == "deny" with input as {"labels": ["surprise"]}
}

test_missing if {
	decision.route == "deny" with input as {}
}

test_empty if {
	decision.route == "deny" with input as {"labels": []}
}

test_invalid_type if {
	decision.route == "deny" with input as {"labels": "public"}
}

test_over_limit if {
	decision.route == "deny" with input as {"labels": ["public", "public", "public", "public", "public", "public", "public", "public", "public"]}
}
