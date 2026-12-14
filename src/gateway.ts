import { verifyApproval } from "./approval";
import compare from "./compare";
import { decisionTrace } from "./trace";
import outputWasm from "../build/output.wasm";
import { inspectOutput, instructions, readEnvelope } from "./output";
import { evaluator, abacPolicy, legacyPolicy, cloudModel } from "./decisions";
import policy from "./index";

type GatewayEnv = { LABEL_PUBLIC_X?: string; LABELS?: D1Database; DOCS?: R2Bucket; MODE?: string; GATEWAY_ID?: string; ACCOUNT_ID?: string; AI_GATEWAY_TOKEN?: string };
const documents = new Map([
  ["announcement", { classification: "public", sha256: "c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84", text: "The open workshop starts at 10:00 on Friday." }],
  ["draft", { classification: "confidential", sha256: "faa611a4815fc660147d7508289e12cda9295729f34a2f0af56712f351a26e96", text: "Internal workshop draft." }],
]);

export default {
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
    try {
      const evaluate = await abacPolicy();
      const allow = evaluate({
        subject: approval.subject,
        resource: {classification: doc.classification, signature_valid: true},
        action: "translate",
        environment: {model: cloudModel, managed_device: approval.managedDevice}
      });
      if (enabled) {
        // Shadow only. A legacy failure must never grant or revoke a v2 decision.
        try {
          const legacy = await legacyPolicy();
          trace.comparison = {v1:legacy({classification:doc.classification}),v2:allow};
        } catch { /* comparison unavailable */ }
      }
      if (!allow) return fail(403, "Policy denied");
    } catch {
      return fail(503, "Policy unavailable");
    }

    pass("ALLOW");
    if (env.MODE !== "mock" && (env.MODE !== "cloudflare" || !env.AI_GATEWAY_TOKEN || !env.GATEWAY_ID?.trim() || !env.ACCOUNT_ID?.match(/^[a-f0-9]{32}$/))) {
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
    if (env.MODE === "mock") {
      try {
        pass();
        pass();
        return await check(JSON.stringify({text:"Майстерня у п’ятницю о 10:00.",language:"uk"}),"mock");
      } catch { return fail(503,"Output unavailable"); }
    }
    try {
      const response = await fetch(
        `https://api.cloudflare.com/client/v4/accounts/${env.ACCOUNT_ID}/ai/v1/chat/completions`,
        {
          method: "POST", redirect: "manual", signal: AbortSignal.timeout(15000),
          headers: {
            Authorization: `Bearer ${env.AI_GATEWAY_TOKEN}`,
            "Content-Type": "application/json",
            "cf-aig-gateway-id": env.GATEWAY_ID!,
            "cf-aig-collect-log": "false",
            "cf-aig-skip-cache": "true"
          },
          body: JSON.stringify({
            model: cloudModel,
            messages: [
              { role: "system", content: "Translate the user text. " + instructions },
              { role: "user", content }
            ],
            stream: false,
            temperature: 0,
            max_tokens: 80
          })
        }
      );
      if (!response.ok) return fail(502, `AI upstream HTTP ${response.status}`);
      pass();
      const output = await readEnvelope(response);
      const text = output?.choices?.[0]?.message?.content;
      if (output?.choices?.length !== 1 || output.choices[0].finish_reason !== "stop" || typeof text !== "string" || !text.trim()) return fail(502, "Invalid AI response");
      pass();
      try { return await check(text,"cloudflare"); }
      catch { return fail(503,"Output unavailable"); }
    } catch {
      return fail(502, "AI request failed");
    }
  }
};
