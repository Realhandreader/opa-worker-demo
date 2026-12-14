#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
opa_bin="${OPA:-opa}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/bundle.tar.gz" "$tmp/abac.wasm"; rmdir "$tmp"' EXIT
"$opa_bin" test policies -v
"$opa_bin" build -t wasm -e abac/allow -e abac/decision -o "$tmp/bundle.tar.gz" policies/abac.rego
tar -xOf "$tmp/bundle.tar.gz" '*policy.wasm' > "$tmp/abac.wasm"
test -s "$tmp/abac.wasm"
cp "$tmp/abac.wasm" build/abac.wasm
