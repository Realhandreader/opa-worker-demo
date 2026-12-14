package security
import rego.v1
default allow := false
allow if {
    input.classification == "public"
}