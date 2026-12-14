import {it,expect,vi} from "vitest";
import {loadPolicy} from "@open-policy-agent/opa-wasm";
import wasm from "../../build/cost.wasm";
import {authorizeCost,estimate} from "../../src/cost";

const request = {abac:true,input_bytes:63,max_tokens:80};
const fresh = () => ({remaining:1_000_000,attempts:0});
async function load() {
  const policy = await loadPolicy(wasm);
  return (input:unknown)=>policy.evaluate(input)[0].result;
}
it.each([
  [{abac:false},"INVALID_CONTEXT"],
  [{input_bytes:4097},"INPUT_LIMIT"],
  [{max_tokens:81},"TOKEN_LIMIT"]
])("does not call the gateway for %j", async (changes,reason)=>{
  const send=vi.fn(), session=fresh();
  const result=await authorizeCost(session,{...request,...changes},await load(),send);
  expect(result.reason).toBe(reason);
  expect(session).toEqual(fresh());
  expect(send).not.toHaveBeenCalled();
});
it("reserves before concurrent calls, then charges only reported usage",async()=>{
  const session={remaining:estimate(191,80),attempts:0};
  const send=vi.fn().mockResolvedValue({status:200,usage:{prompt_tokens:36,completion_tokens:18}});
  const policy=await load();
  const both=await Promise.all([1,2].map(()=>authorizeCost(session,request,policy,send)));
  expect(both.map(x=>x.reason)).toEqual(["ACCOUNTED","BUDGET_EXHAUSTED"]);
  expect(send).toHaveBeenCalledTimes(1);
  expect(session.remaining).toBe(estimate(191,80)-51102);
});
it.each([
  ["Spending limit exceeded","GATEWAY_SPEND_CAP"],
  ["Rate limit exceeded","GATEWAY_RATE_LIMIT"],
  ["other","GATEWAY_429"]
])("distinguishes gateway rejection %s without retries",async(message,reason)=>{
  const session={...fresh(),attempts:9}, policy=await load();
  const send=vi.fn().mockResolvedValue({status:429,error:{message}});
  expect((await authorizeCost(session,request,policy,send)).reason).toBe(reason);
  expect(session.remaining).toBe(message==="other"?1_000_000-estimate(191,80):1_000_000);
  expect((await authorizeCost(session,request,policy,send)).reason).toBe("SESSION_QUOTA");
  expect(send).toHaveBeenCalledTimes(1);
});
it.each([undefined,{prompt_tokens:-1,completion_tokens:1}])("keeps reservation on missing or invalid usage",async usage=>{
  const s=fresh();
  const r=await authorizeCost(s,request,await load(),async()=>({status:200,usage}));
  expect(r.reason).toBe("USAGE_UNKNOWN");
  expect(s.remaining).toBe(fresh().remaining-r.reserve);
});
it("keeps reservation on timeout",async()=>{
  const s=fresh();
  const send=vi.fn().mockRejectedValue(Error("timeout"));
  const r=await authorizeCost(s,request,await load(),send);
  expect(s.remaining).toBe(fresh().remaining-r.reserve);
  expect(r.reason).toBe("USAGE_UNKNOWN");
  expect(send).toHaveBeenCalledTimes(1);
});
it("fails closed on malformed policy output",async()=>{
  const send=vi.fn();
  await expect(authorizeCost(fresh(),request,()=>({allow:true}),send)).rejects.toThrow();
  expect(send).not.toHaveBeenCalled();
});
