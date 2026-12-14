// Lab only. Rates in nano-USD per token (Cloudflare Workers AI pricing, 2026-12-14).
export const labGateway = "demo-budget-gateway";
export const labModel = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
export const amount = (nano:number) => "$" + (nano / 1e9).toFixed(9);
export function estimate(prompt:number, completion:number) {
  if (![prompt,completion].every(n=>Number.isSafeInteger(n) && n>=0 && n<=1_000_000))
    throw Error("Invalid token counts");
  return prompt * 293 + completion * 2253;
}

export type Session = { remaining:number; attempts:number };
type RequestCost = {abac:boolean; input_bytes:number; max_tokens:number; wrapper_bytes?:number; max_reserve_nusd?:number; profile?:"test"|"demo"};
type Result = {status:number; usage?:{prompt_tokens:number; completion_tokens:number}; error?:{message?:string}};
export async function authorizeCost(session:Session, request:RequestCost,
    evaluate:(input:unknown)=>unknown, send:()=>Promise<Result>,
    claim?:(reserve:number)=>Promise<{writes:number;reserved:number;day:string}|null>) {
  // Approximate upper allowance for our fixed prompt and chat wrapper, not a provider quote.
  const reserve = estimate(request.input_bytes+(request.wrapper_bytes??0)+128,request.max_tokens);
  const before = {...session};
  const input = {max_reserve_nusd:300000,...request,...before,reserve,model:labModel,gateway:labGateway,operation:"translate"};
  const decision = evaluate(input) as {allow:boolean;reason:string};
  if (typeof decision?.allow !== "boolean" || typeof decision.reason !== "string" ||
      decision.allow !== (decision.reason==="WITHIN_BUDGET")) throw Error("Invalid cost policy result");
  const trace = {before,reserve,abac:request.abac,decision,after:before,
    db:null as {writes:number;reserved:number;day:string}|null,http:0,reason:decision.reason,estimated:null as number|null,tokens:null as number|null};
  if (!decision.allow) return trace;
  // Reserve synchronously before the first await so concurrent calls share the same budget.
  session.remaining -= reserve;
  session.attempts++;
  if (claim) {
    try { trace.db = await claim(reserve); }
    catch { trace.reason = "DB_UNAVAILABLE"; }
    if (!trace.db) {
      session.remaining += reserve;
      session.attempts--;
      return {...trace,after:{...session},reason:trace.reason === "DB_UNAVAILABLE" ? trace.reason : "DB_BUDGET_EXHAUSTED"};
    }
  }
  trace.reason = "USAGE_UNKNOWN";
  try {
    const response = await send();
    trace.http = response.status;
    if (response.status === 429) {
      const msg = response.error?.message;
      trace.reason = msg === "Spending limit exceeded" ? "GATEWAY_SPEND_CAP" :
        msg === "Rate limit exceeded" ? "GATEWAY_RATE_LIMIT" : "GATEWAY_429";
      // Only release funds for a confirmed pre-inference refusal.
      if (trace.reason !== "GATEWAY_429") session.remaining += reserve;
    } else if (response.status === 200 && response.usage) {
      const {prompt_tokens,completion_tokens} = response.usage;
      const charge = estimate(prompt_tokens,completion_tokens);
      trace.estimated = charge;
      trace.tokens = prompt_tokens + completion_tokens;
      session.remaining = Math.max(0,session.remaining + reserve - charge);
      trace.reason = charge > reserve ? "RESERVATION_EXCEEDED" : "ACCOUNTED";
    }
  } catch { /* Keep the reservation on timeout or unknown usage. No retries. */ }
  return {...trace,after:{...session}};
}
