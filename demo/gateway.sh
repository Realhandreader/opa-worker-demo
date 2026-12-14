#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
if [ ! -s .dev.vars ]; then
  umask 077
  read -r -s -p 'AI Gateway token: ' token
  echo
  [[ "$token" =~ ^[A-Za-z0-9._-]+$ ]] || exit 1
  printf 'AI_GATEWAY_TOKEN=%s\n' "$token" > .dev.vars
  unset token
fi
public_x=$(node demo/keys.mjs)
test -n "$public_x"
exec node_modules/.bin/wrangler dev --var "LABEL_PUBLIC_X:$public_x" --config wrangler.live.jsonc --ip 127.0.0.1 --port "${PORT:-8787}"
