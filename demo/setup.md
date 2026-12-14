## AI Security Stand demo

Use Node 24 and `npm ci`. Compiled policies are included. For a rehearsal without Cloudflare credentials, run `npm run demo:gateway` in one terminal. In another terminal run:

```sh
npm run demo
npm run demo:compare
npm run demo:jws
npm run demo:output
```

The mock gateway listens on 127.0.0.1:8787. The JWS command runs seven scenes against local fixtures. Only the last returns a simulated translation. The local output scenarios also work without a server. See [presentation plan](presentation-plan.md), [Pop!_OS](pop-os.md) and [storage](storage.md).

- `src/index.ts` remains the routing Worker. `policies/policy.rego` produces route/reason decisions.
- `src/compare.ts` runs `legacy.rego` and `abac.rego` on 11 synthetic inputs. No model or storage bindings.
- `src/gateway.ts` checks signed demo attributes, the registry and ABAC before retrieval. Structured obligations and D1 budget reservations also gate inference. See [cost setup](cost-lab.md). `output.rego` controls release after local checks. Identity and device claims are simulated.
- Rebuild demo modules using `npm run build:demo` with OPA on PATH. Run `npm run typecheck` and `npx vitest run` to check the bundled modules.

Live mode is optional. Copy `wrangler.live.example.jsonc` to the ignored `wrangler.live.jsonc`, configure your own account, demo-budget-gateway, dedicated D1 and R2 resources, and follow [storage notes](storage.md). Run `node demo/seed.mjs --seed` only for initial setup. Run `bash demo/gateway.sh` instead of the mock server and `node demo/live-jws.mjs` for live inference. Never commit .dev.vars or the local signing keys. Live inference consumes provider quota.
