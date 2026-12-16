#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
opa_bin="${OPA:-opa}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
"$opa_bin" build -t wasm -e routing/decision -e risk/decision -e minimize/allow -e abac/decision -o "$tmp/bundle.tar.gz" \
  policies/routing.rego policies/risk.rego policies/minimize.rego policies/abac.rego policies/cost.rego
member=$(tar -tzf "$tmp/bundle.tar.gz" 2>/dev/null | grep -E '(^|/)policy\.wasm$')
tar -xOzf "$tmp/bundle.tar.gz" "$member" > "$tmp/routing.wasm"
test -s "$tmp/routing.wasm"
install -m 0644 "$tmp/routing.wasm" build/routing.wasm
