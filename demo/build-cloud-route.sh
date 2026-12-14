#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
opa_bin="${OPA:-opa}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/bundle.tar.gz" "$tmp/cloud_route.wasm"; rmdir "$tmp"' EXIT
"$opa_bin" test policies -v
"$opa_bin" build -t wasm -e cloud_route/decision -o "$tmp/bundle.tar.gz" policies/cloud_route.rego policies/abac.rego
tar -xOf "$tmp/bundle.tar.gz" '*policy.wasm' > "$tmp/cloud_route.wasm"
test -s "$tmp/cloud_route.wasm"
cp "$tmp/cloud_route.wasm" build/cloud_route.wasm
