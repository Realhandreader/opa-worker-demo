#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
public_x=$(node demo/keys.mjs --mock)
test -n "$public_x"
exec node_modules/.bin/wrangler dev --local --config wrangler.gateway.jsonc --var "LABEL_PUBLIC_X:$public_x" --ip 127.0.0.1 --port "${PORT:-8787}"
