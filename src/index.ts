import { loadPolicy } from "@open-policy-agent/opa-wasm";
import policyWasm from "../build/policy.wasm";

const DENY = { route: "deny", reason: "unverified_label" } as const;
const REASONS = {
  deny: "unverified_label",
  local: "local_only_in_context",
  cloud: "all_documents_public",
} as const;

type Route = keyof typeof REASONS;
type Decision = { route: Route; reason: (typeof REASONS)[Route] };

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function readDecision(results: unknown): Decision {
  if (!Array.isArray(results) || results.length !== 1 || !record(results[0])) {
    throw new Error("Invalid policy evaluation");
  }
  const value = results[0].result;
  if (!record(value) || Object.keys(value).length !== 2) {
    throw new Error("Invalid decision");
  }
  const { route, reason } = value;
  if (typeof route !== "string" || !Object.hasOwn(REASONS, route) || REASONS[route as Route] !== reason) {
    throw new Error("Invalid route or reason");
  }
  return value as Decision;
}

const DEMO_MODEL = "@cf/mistralai/mistral-small-3.1-24b-instruct";
const DEMO_PROMPTS = {
  museum: "Навчальний приклад: музей «Каштан» відкривається о 10:00. Стисло українською скажи, о котрій він відкривається.",
  "dlp-test": "Synthetic DLP test. Test credit card number: 4111 1111 1111 1111. Respond only with OK.",
} as const;
interface Env {
  AI?: Ai;
  DEMO_GATEWAY_ID?: string;
  DEMO_INFER_KEY?: string;
}

function response(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
}

export function dlpError(error: unknown): string | null {
  const e = record(error) ? error : {};
  const message = typeof e.message === "string" ? e.message : "";
  if (String(e.code) === "2029" || /\b2029\b|request content blocked due to dlp/i.test(message)) return "dlp_blocked_request";
  if (String(e.code) === "2030" || /\b2030\b|response content blocked due to dlp/i.test(message)) return "dlp_blocked_response";
  return null;
}

async function demoInfer(input: unknown, env: Env, policy: Awaited<ReturnType<typeof loadPolicy>>): Promise<Response> {
  if (!record(input) || Object.keys(input).length !== 2 || typeof input.trace !== "string" ||
      !/^[0-9a-f]{16}$/.test(input.trace) || typeof input.scenario !== "string" ||
      !Object.hasOwn(DEMO_PROMPTS, input.scenario)) {
    return response({ error: "synthetic_scenario_required" }, 400);
  }
  // The content and its label are defined here, never supplied by a caller.
  const decision = readDecision(policy.evaluate({ labels: ["public"] }));
  if (decision.route !== "cloud") return response({ error: "policy_denied" }, 403);
  if (!env.AI || env.DEMO_GATEWAY_ID !== "demo-ai-gateway") {
    return response({ error: "cloud_not_configured" }, 503);
  }
  try {
    const result = await env.AI.run(DEMO_MODEL, {
      messages: [{ role: "user", content: DEMO_PROMPTS[input.scenario as keyof typeof DEMO_PROMPTS] }],
      max_tokens: 64, temperature: 0, stream: false,
    }, { gateway: { id: env.DEMO_GATEWAY_ID, skipCache: true, collectLog: false } });
    if (!record(result) || typeof result.response !== "string" || !result.response.trim()) {
      return response({ error: "cloud_response_invalid" }, 502);
    }
    return response({ route: "cloud", gateway: env.DEMO_GATEWAY_ID, model: DEMO_MODEL,
      trace_id: input.trace, answer: result.response });
  } catch (error) {
    const blocked = dlpError(error);
    return response({ error: blocked ?? "cloud_provider_unavailable", trace_id: input.trace }, blocked ? 403 : 502);
  }
}

/** The policy endpoint never forwards its payload. Model calls use a separate synthetic-only path. */
export default {
  async fetch(request: Request, env: Env = {}): Promise<Response> {
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST" } });
    }
    const path = new URL(request.url).pathname;
    const demo = path === "/v1/demo-infer";
    const modern = path === "/v1/decide";
    if (demo) {
      const encoder = new TextEncoder();
      const expected = env.DEMO_INFER_KEY;
      const auth = request.headers.get("Authorization") ?? "";
      if (!expected || !/^[a-f0-9]{64}$/.test(expected) || !/^Bearer [a-f0-9]{64}$/.test(auth) ||
          !crypto.subtle.timingSafeEqual(encoder.encode(auth.slice(7)), encoder.encode(expected))) {
        return response({ error: "unauthorized" }, 401);
      }
    }
    const fail = (error: string, status: number) => Response.json(
      modern ? { ...DENY, error } : { allow: false, error },
      { status, headers: { "Cache-Control": "no-store" } },
    );

    let input: unknown;
    const reader = request.body?.getReader();
    const parts: Uint8Array[] = [];
    let size = 0;
    try {
      if (!reader) return fail("Invalid JSON", 400);
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        size += chunk.value.byteLength;
        if (size > 4096) {
          await reader.cancel().catch(() => {});
          return fail("Payload too large", 413);
        }
        parts.push(chunk.value);
      }
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const part of parts) {
        bytes.set(part, offset);
        offset += part.byteLength;
      }
      input = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes));
    } catch {
      return fail("Invalid JSON", 400);
    }

    if (modern && (!record(input) || Object.keys(input).some((key) => key !== "labels"))) {
      return fail("Only label metadata accepted", 400);
    }
    // Keep the previous boolean wire contract; only the old public label was allowed.
    const policyInput = modern ? input : { labels: [record(input) ? input.classification : null] };
    try {
      const policy = await loadPolicy(policyWasm);
      if (demo) return await demoInfer(input, env, policy);
      const decision = readDecision(policy.evaluate(policyInput));
      return Response.json(modern ? decision : { allow: decision.route === "cloud" }, {
        headers: { "Cache-Control": "no-store" },
      });
    } catch {
      return fail("Policy execution failed", 503);
    }
  },
};
