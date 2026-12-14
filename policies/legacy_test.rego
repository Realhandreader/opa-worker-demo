package security
import rego.v1

test_allow_public if {
  allow with input as {"classification": "public"}
}

test_deny_confidential if {
  not allow with input as {"classification": "confidential"}
}

test_deny_missing_classification if {
  not allow with input as {}
}