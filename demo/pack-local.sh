#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Allowlist only. No Wrangler data, keys, credentials or cloud configuration.
COPYFILE_DISABLE=1 tar -czf demo/pop-os-output.tar.gz package.json \
  demo/{local-output.mjs,trace.mjs,output-replay.txt,pop-os.md} \
  src/{output,approval,obligations}.ts build/{abac,output}.wasm policies/{abac,output}.rego \
  node_modules/{@open-policy-agent/opa-wasm,sprintf-js,zod,jose}
