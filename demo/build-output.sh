#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
opa_bin="${OPA:-opa}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/bundle.tar.gz" "$tmp/output.wasm"; rmdir "$tmp"' EXIT
"$opa_bin" test policies -v
"$opa_bin" build -t wasm -e output/allow -o "$tmp/bundle.tar.gz" policies/output.rego
tar -xOf "$tmp/bundle.tar.gz" '*policy.wasm' > "$tmp/output.wasm"
test -s "$tmp/output.wasm"
cp "$tmp/output.wasm" build/output.wasm
