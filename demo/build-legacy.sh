#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
opa_bin="${OPA:-opa}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/bundle.tar.gz" "$tmp/legacy.wasm"; rmdir "$tmp"' EXIT
"$opa_bin" test policies -v
"$opa_bin" build -t wasm -e security/allow -o "$tmp/bundle.tar.gz" policies/legacy.rego
tar -xOf "$tmp/bundle.tar.gz" '*policy.wasm' > "$tmp/legacy.wasm"
test -s "$tmp/legacy.wasm"
cp "$tmp/legacy.wasm" build/legacy.wasm
