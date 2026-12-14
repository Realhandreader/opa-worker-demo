import { loadPolicy } from "@open-policy-agent/opa-wasm";
import costWasm from "../build/cost.wasm";
import { authorizeCost, labGateway, labModel } from "./cost";
import { claimBudget } from "./cost-db";

import { verifyApproval } from "./approval";
import compare from "./compare";
import { decisionTrace } from "./trace";
import outputWasm from "../build/output.wasm";
import { inspectOutput, instructions, readEnvelope } from "./output";
import { evaluator, structuredPolicy, abacPolicy, legacyPolicy, cloudModel } from "./decisions";
import policy from "./index";

type GatewayEnv = { LABEL_PUBLIC_X?: string; LABELS?: D1Database; DOCS?: R2Bucket; MODE?: string; GATEWAY_ID?: string; ACCOUNT_ID?: string; AI_GATEWAY_TOKEN?: string };
const documents = new Map([
  ["announcement", { classification: "public", sha256: "c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84", text: "The open workshop starts at 10:00 on Friday." }],
  ["draft", { classification: "confidential", sha256: "faa611a4815fc660147d7508289e12cda9295729f34a2f0af56712f351a26e96", text: "Internal workshop draft." }],
]);

// Per-isolate estimate only. D1 enforces the shared daily limit.
export function createGateway() {
  let session = {remaining:1_000_000,attempts:0};
  let day = "";
  return {
    async fetch(request: Request, env: GatewayEnv): Promise<Response> {
      const path = new URL(request.url).pathname;
      if (path === "/compare") return compare.fetch(request);
      if (path !== "/ai") return policy.fetch(request);
      if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
      const { enabled, trace, pass, fail, release } = decisionTrace(request, env.MODE === "mock");
      const input = await request.json<unknown>().catch(() => null);
      if (!input || typeof input !== "object" || Object.keys(input).length !== 1 ||
          !("document_id" in input) || typeof input.document_id !== "string") {
        return fail(400, "Expected document_id only");
      }
      const id = input.document_id;
      if (!documents.has(id)) return fail(403, "Unknown document");
      pass();
      const approval = await verifyApproval(request.headers.get("X-Label-JWS"), env.LABEL_PUBLIC_X, id);
      if (approval.error) return fail(approval.status, approval.error);
      pass();
      let doc: { classification: string; sha256?: string; text?: string } | null | undefined;
      try {
        doc = env.MODE === "mock" ? documents.get(id) :
          await env.LABELS?.prepare("SELECT classification, sha256 FROM labels WHERE id = ?")
            .bind(id).first<{classification: string; sha256: string}>();
      } catch {
        return fail(503, "Registry unavailable");
      }
      if (!doc) return fail(403, "Unknown document");
      if (approval.classification !== doc.classification ||
          approval.sha256 !== doc.sha256) {
        return fail(403, "Registry mismatch");
      }
      pass();
      // The demo editor signs simulated identity and device attributes.
      // The operation and destination come from this handler, never the caller.
      let decision;
      try {
        const context = {
          subject: approval.subject,
          resource: {classification: doc.classification, signature_valid: true},
          action: "translate",
          environment: {model: cloudModel, managed_device: approval.managedDevice}
        };
        const allow = (await abacPolicy())(context);
        if (enabled) {
          // Shadow only. A legacy failure must never grant or revoke a v2 decision.
          try {
            const legacy = await legacyPolicy();
            trace.comparison = {v1:legacy({classification:doc.classification}),v2:allow};
          } catch { /* comparison unavailable */ }
        }
        if (!allow) return fail(403, "Policy denied");
        pass("ALLOW");
        decision = (await structuredPolicy())(context);
        trace.decision = decision;
      } catch {
        return fail(503, "Policy unavailable");
      }

      if (!decision.allow) return fail(403,"V3_DENIED");
      const rules = decision.obligations;
      if (rules.route !== "cloud" || rules.model !== cloudModel || rules.gateway !== labGateway)
        return fail(403,"ROUTE_UNSUPPORTED");
      // This demo has no independent reviewer. A request cannot approve itself.
      if (rules.require_review) return fail(403,"REVIEW_REQUIRED");
      pass();
      if (env.MODE !== "mock" && (env.MODE !== "cloudflare" || !env.AI_GATEWAY_TOKEN || env.GATEWAY_ID !== rules.gateway || cloudModel !== labModel || !env.ACCOUNT_ID?.match(/^[a-f0-9]{32}$/))) {
        return fail(503, "Gateway unavailable");
      }
      pass();
      let content: string;
      try {
        const object = env.MODE === "mock"
          ? {size: doc.text!.length, arrayBuffer: () => new TextEncoder().encode(doc.text!)}
          : await env.DOCS?.get(id + ".txt");
        if (!object || object.size > 4096) return fail(503, "Document unavailable");
        const bytes = await object.arrayBuffer();
        pass();
        const hash = await crypto.subtle.digest("SHA-256", bytes);
        const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
        if (hex !== approval.sha256) return fail(403, "Document changed");
        content = new TextDecoder("utf-8", {fatal:true, ignoreBOM:false}).decode(bytes);
      } catch {
        return fail(503, "Document unavailable");
      }
      pass();
      const audience = (approval.subject as {role?:unknown})?.role;
      const check = async (raw:unknown,mode:string) =>
        release(inspectOutput(raw,content,"translate",audience,await evaluator(outputWasm)),mode);
      const system = "Translate the user text. " + instructions;
      const encoder = new TextEncoder();
      const mock = env.MODE === "mock";
      const today = new Date().toISOString().slice(0,10);
      if (day !== today) {
        day = today;
        session = {remaining:1_000_000,attempts:0};
      }
      let output:unknown;
      try {
        const policy = await loadPolicy(costWasm);
        const budget = mock ? {remaining:1_000_000,attempts:0} : session;
        const cost = await authorizeCost(budget,{
          abac:true,input_bytes:encoder.encode(content).length,
          wrapper_bytes:encoder.encode(system).length,max_tokens:rules.max_tokens,
          max_reserve_nusd:rules.max_reserve_nusd
        },input=>policy.evaluate(input)[0]?.result,async()=>{
          if (mock) return {status:200,usage:{prompt_tokens:85,completion_tokens:31}};
          const response = await fetch(
            `https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}/ai/v1/chat/completions`,
            {
              method: "POST", redirect: "manual", signal: AbortSignal.timeout(15000),
              headers: {
                Authorization: `Bearer ${env.AI_GATEWAY_TOKEN}`,
                "Content-Type": "application/json",
                "cf-aig-gateway-id": env.GATEWAY_ID!,
                "cf-aig-collect-log": String(rules.collect_log),
                "cf-aig-skip-cache": String(rules.skip_cache)
              },
              body: JSON.stringify({
                model: rules.model,
                messages: [
                  { role: "system", content: system },
                  { role: "user", content }
                ],
                stream: false,
                temperature: 0,
                max_tokens: rules.max_tokens
              })
            }
          );
          const body = await readEnvelope(response).catch(()=>null);
          output = body;
          return {status:response.status,usage:body?.usage,error:body?.error};
        },mock ? undefined : reserve=>claimBudget(env.LABELS!,reserve));
        trace.cost = cost;
        if (!cost.decision.allow) return fail(429,cost.reason);
        pass("ALLOW");
        if (cost.reason === "DB_UNAVAILABLE") return fail(503,cost.reason);
        if (cost.reason === "DB_BUDGET_EXHAUSTED") return fail(429,cost.reason);
        pass();
        if (cost.http === 429) return fail(429,cost.reason);
        if (cost.http !== 200) return fail(502,"AI request failed");
        pass();
        if (mock) {
          pass();
          return await check(JSON.stringify({text:"Майстерня у п’ятницю о 10:00.",language:"uk"}),"mock");
        }
        const result = output as {choices?:{message?:{content?:string};finish_reason?:string}[]} | null;
        const text = result?.choices?.[0]?.message?.content;
        if (result?.choices?.length !== 1 || result.choices[0].finish_reason !== "stop" || typeof text !== "string" || !text.trim()) return fail(502, "Invalid AI response");
        pass();
        return await check(text,"cloudflare");
      } catch {
        return fail(503, "Policy or output unavailable");
      }
    }
  };
}
export default createGateway();
