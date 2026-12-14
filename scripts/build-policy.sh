#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${OPA:=opa}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
"$OPA" check --strict policies
"$OPA" build --target wasm --entrypoint demo/routing/decision --output "$tmp/bundle.tar.gz" policies/policy.rego
mkdir -p build
tar -xOzf "$tmp/bundle.tar.gz" '*policy.wasm' > "$tmp/policy.wasm"
test -s "$tmp/policy.wasm"
install -m 644 "$tmp/policy.wasm" build/policy.wasm
