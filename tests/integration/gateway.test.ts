import { afterEach, expect, it, vi } from "vitest";
import { SignJWT, generateKeyPair, exportJWK } from "jose";
import {createGateway} from "../../src/gateway";
let gateway=createGateway();
const bytes = new TextEncoder().encode("Friday 10:00");
const good = "Майстерня о 10:00 у п’ятницю.";
const answer = (text:string) => Response.json({choices:[{
  finish_reason:"stop", message:{content:JSON.stringify({language:"uk",text})}
}]});
const digest = async () => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)), b=>b.toString(16).padStart(2,"0")).join("");
const get = vi.fn(async () => ({size:bytes.length,arrayBuffer:async()=>bytes.buffer}));
const claim = vi.fn(async()=>({day:"2026-12-14",writes:1,reserved:310000} as object|null));
const prepare = vi.fn((sql:string) => {
  if(sql.startsWith("INSERT INTO cost_lab_budget")) return {bind:()=>({first:claim})};
  expect(sql).toMatch(/^SELECT /);
  return {bind:(id:string)=>({first:async()=>({
    classification:id==="announcement"?"public":"confidential", sha256:await digest()
  })})};
});
const env = {LABELS:{prepare} as unknown as D1Database, DOCS:{get} as unknown as R2Bucket, MODE:"cloudflare", ACCOUNT_ID:"a".repeat(32), GATEWAY_ID:"demo-budget-gateway", AI_GATEWAY_TOKEN:"fake"};
async function signed(id:string, extra = {}) {
  const keys = await generateKeyPair("Ed25519");
  const now = Math.floor(Date.now()/1000);
  const token = await new SignJWT({
    subject:{role:"employee",department:"finance",mfa:true}, managed_device:true,
    document_id:id, classification:id==="announcement"?"public":"confidential", sha256:await digest(),
    iss:"demo-editor", aud:"demo-gateway", iat:now, exp:now+60, ...extra
  }).setProtectedHeader({alg:"Ed25519",kid:"stage",typ:"demo-label+jwt"}).sign(keys.privateKey);
  return { token, x:(await exportJWK(keys.publicKey)).x };
}
const call = async (body: {document_id:string}, config = env, extra = {}, omit = false) => {
  const {token,x} = await signed(body.document_id,extra);
  return gateway.fetch(new Request("http://localhost/ai", {
    method:"POST", body:JSON.stringify(body), headers:omit ? {} : {"X-Label-JWS":token}
  }), {...config,LABEL_PUBLIC_X:x});
};
afterEach(() => { gateway=createGateway(); vi.unstubAllGlobals(); vi.clearAllMocks(); });
it.each([
  [{document_id:"draft"},403],
  [{document_id:"missing"},403],
  [{document_id:"draft",classification:"public"},400],
] as const)("blocks %j before AI", async (body,status) => {
  const send = vi.fn();
  vi.stubGlobal("fetch",send);
  expect((await call(body)).status).toBe(status);
  expect(send).not.toHaveBeenCalled();
  expect(get).not.toHaveBeenCalled();
  expect(prepare).toHaveBeenCalledTimes(status === 403 && body.document_id === "draft" ? 1 : 0);
});
it("routes approved text to the selected gateway", async () => {
  const send = vi.fn().mockResolvedValue(answer(good));
  vi.stubGlobal("fetch",send);
  expect(await (await call({document_id:"announcement"})).json()).toEqual({allow:true,mode:"cloudflare",response:good});
  expect(send).toHaveBeenCalledTimes(1);
  expect(prepare).toHaveBeenCalledTimes(2);
  expect(get).toHaveBeenCalledTimes(1);
  expect(get).toHaveBeenCalledWith("announcement.txt");
  expect(JSON.parse(send.mock.calls[0][1].body)).toMatchObject({max_tokens:80,model:"@cf/meta/llama-3.3-70b-instruct-fp8-fast"});
  expect(send.mock.calls[0][1].headers).toMatchObject({"cf-aig-skip-cache":"true","cf-aig-collect-log":"false"});
  expect(send.mock.calls[0][1].redirect).toBe("manual");
  expect(send.mock.calls[0][1].headers).toMatchObject({"cf-aig-gateway-id":"demo-budget-gateway",Authorization:"Bearer fake"});
});
it("fails closed without credentials or when upstream rejects", async () => {
  const send = vi.fn().mockResolvedValue(new Response(null,{status:401}));
  vi.stubGlobal("fetch",send);
  expect((await call({document_id:"announcement"},{...env,AI_GATEWAY_TOKEN:""})).status).toBe(503);
  expect(send).not.toHaveBeenCalled();
  expect((await call({document_id:"announcement"})).status).toBe(502);
});
it("rejects modified bytes without sending them to AI", async () => {
  get.mockResolvedValueOnce({size:1,arrayBuffer:async()=>new ArrayBuffer(1)});
  const send = vi.fn();
  vi.stubGlobal("fetch",send);
  expect((await call({document_id:"announcement"})).status).toBe(403);
  expect(send).not.toHaveBeenCalled();
});
it("does not fall back to fixtures when storage is unavailable", async () => {
  const send = vi.fn();
  vi.stubGlobal("fetch",send);
  prepare.mockImplementationOnce(()=>{throw Error("offline")});
  expect((await call({document_id:"announcement"})).status).toBe(503);
  expect(get).not.toHaveBeenCalled();
  get.mockRejectedValueOnce(Error("offline"));
  expect((await call({document_id:"announcement"})).status).toBe(503);
  expect(send).not.toHaveBeenCalled();
});
it.each([{aud:"other"},{iss:"other"},{document_id:"draft"},{exp:1},{exp:9999999999}])(
  "rejects invalid signed context %j before D1",async extra=>{
    expect((await call({document_id:"announcement"},env,extra)).status).toBe(403);
    expect(prepare).not.toHaveBeenCalled();
  });
it("requires a signature from the pinned issuer key",async()=>{
  expect((await call({document_id:"announcement"},env,{},true)).status).toBe(403);
  const {token}=await signed("announcement");
  const {x}=await signed("announcement");
  const r=await gateway.fetch(new Request("http://localhost/ai",{
    method:"POST",body:JSON.stringify({document_id:"announcement"}),headers:{"X-Label-JWS":token}
  }),{...env,LABEL_PUBLIC_X:x});
  expect(r.status).toBe(403);
  expect(prepare).not.toHaveBeenCalled();
});
it.each([{sha256:"0".repeat(64)},{classification:"confidential"}])(
  "rejects signed disagreement with D1 %j",async extra=>{
    const res=await call({document_id:"announcement"},env,extra);
    expect(res.status).toBe(403);
    expect(prepare).toHaveBeenCalledTimes(1);
    expect(get).not.toHaveBeenCalled();
  });

it.each([
  [{subject:{role:"employee",mfa:false}},403],
  [{subject:{role:"guest",mfa:true}},403],
  [{subject:undefined},403],
  [{managed_device:false},403],
  [{},200]
] as const)("enforces v2 with v1 in shadow %j",async(extra,status)=>{
  const {token,x}=await signed("announcement",extra);
  const send=vi.fn().mockResolvedValue(answer(good));
  vi.stubGlobal("fetch",send);
  const res=await gateway.fetch(new Request("http://localhost/ai",{
    method:"POST",body:JSON.stringify({document_id:"announcement"}),
    headers:{"X-Label-JWS":token,"X-Demo-Trace":"1"}
  }),{...env,LABEL_PUBLIC_X:x});
  expect(res.status).toBe(status);
  const data=await res.json();
  expect(data.trace.comparison).toEqual({v1:true,v2:status===200});
  expect(data.trace.steps.map((s:{status:string})=>s.status)).toEqual(
    ["PASS","PASS","PASS",...(status===200?["ALLOW","PASS","PASS","PASS","PASS","ALLOW","ALLOW",...Array(4).fill("PASS")]:["DENY",...Array(10).fill("SKIP")])]);
  expect(JSON.stringify(data.trace)).not.toContain(token);
  expect(get).toHaveBeenCalledTimes(status===200?1:0);
  expect(send).toHaveBeenCalledTimes(status===200?1:0);
});
it("compares both wasm modules without IO",async()=>{
  const send=vi.fn();
  vi.stubGlobal("fetch",send);
  const res=await gateway.fetch(new Request("http://localhost/compare"),env);
  const {results}=await res.json();
  expect(results).toHaveLength(11);
  for(const {scenario,v1,v2,trace} of results){
    expect(v1).toBe(["public","no_mfa","unmanaged","guest","unsigned","wrong_action","wrong_model"].includes(scenario));
    expect(v2).toBe(["public","internal"].includes(scenario));
    expect(trace[1].status).toBe(v2?"ALLOW":"DENY");
  }
  expect(send).not.toHaveBeenCalled();
  expect(get).not.toHaveBeenCalled();
  expect(prepare).not.toHaveBeenCalled();
});
it.each([
  ["Майстерня о 14:00 у п’ятницю.","FACT_MISMATCH"],
  ["Майстерня о 10:00 у понеділок.","FACT_MISMATCH"],
  [good+" DEMO_SECRET","DLP_MATCH"],
  [good+" user@example.org","DLP_MATCH"],
  [good+" https://example.org","UNEXPECTED_LINK"],
  [good+"\u001b","UNSAFE_TERMINAL"],
  [good.repeat(100),"SIZE_LIMIT"]
])("withholds unsafe output %j",async(text,reason)=>{
  vi.stubGlobal("fetch",vi.fn().mockResolvedValue(answer(text)));
  const res=await call({document_id:"announcement"});
  expect(res.status).toBe(403);
  expect(await res.json()).toEqual({allow:false,error:reason});
});
it.each(["invalid",JSON.stringify({language:"uk",text:good,extra:true}),"{}"])("rejects malformed output %j",async content=>{
  vi.stubGlobal("fetch",vi.fn().mockResolvedValue(Response.json({choices:[{finish_reason:"stop",message:{content}}]})));
  const res=await call({document_id:"announcement"});
  expect(await res.json()).toEqual({allow:false,error:"INVALID_SCHEMA"});
});
it("rejects oversized provider response before parsing",async()=>{
  vi.stubGlobal("fetch",vi.fn().mockResolvedValue(new Response("x".repeat(18000))));
  expect((await call({document_id:"announcement"})).status).toBe(502);
});
it("shows the output denial but never the rejected payload in the trace", async () => {
  const {token,x}=await signed("announcement");
  const rejected="Майстерня о 14:00 у п’ятницю.";
  vi.stubGlobal("fetch",vi.fn().mockResolvedValue(answer(rejected)));
  const res=await gateway.fetch(new Request("http://localhost/ai",{
    method:"POST",body:JSON.stringify({document_id:"announcement"}),
    headers:{"X-Label-JWS":token,"X-Demo-Trace":"1"}
  }),{...env,LABEL_PUBLIC_X:x});
  expect(res.status).toBe(403);
  const data=await res.json();
  expect(data.trace.comparison.v2).toBe(true);
  expect(data.trace.output.slice(-2).map((s:{status:string})=>s.status)).toEqual(["DENY","SKIP"]);
  expect(data.error).toBe("FACT_MISMATCH");
  expect(JSON.stringify(data)).not.toContain(rejected);
});
it("checks the mock registry digest before evaluating ABAC",async()=>{
  const res=await call({document_id:"announcement"},{...env,MODE:"mock"},{sha256:"0".repeat(64)});
  expect(res.status).toBe(403);
  expect(await res.json()).toEqual({allow:false,error:"Registry mismatch"});
  expect(prepare).not.toHaveBeenCalled();
  expect(get).not.toHaveBeenCalled();
});

it("stops before inference if D1 quota is exhausted or unavailable",async()=>{
  const send=vi.fn();
  vi.stubGlobal("fetch",send);
  claim.mockResolvedValueOnce(null).mockRejectedValueOnce(Error("offline"));
  expect((await call({document_id:"announcement"})).status).toBe(429);
  expect((await call({document_id:"announcement"})).status).toBe(503);
  expect(send).not.toHaveBeenCalled();
});
it("rejects another gateway before a write",async()=>{
  expect((await call({document_id:"announcement"},{...env,GATEWAY_ID:"other"})).status).toBe(503);
  expect(claim).not.toHaveBeenCalled();
});
it("links ABAC, D1, cost and a gateway spending refusal in one trace",async()=>{
  const {token,x}=await signed("announcement");
  const send=vi.fn().mockResolvedValue(Response.json({error:{message:"Spending limit exceeded"}},{status:429}));
  vi.stubGlobal("fetch",send);
  const res=await gateway.fetch(new Request("http://localhost/ai",{
    method:"POST",body:JSON.stringify({document_id:"announcement"}),
    headers:{"X-Label-JWS":token,"X-Demo-Trace":"1"}
  }),{...env,LABEL_PUBLIC_X:x});
  expect(res.status).toBe(429);
  const {trace}=await res.json();
  expect(trace.cost).toMatchObject({reason:"GATEWAY_SPEND_CAP",db:{writes:1},http:429,abac:true});
  expect(trace.output).toEqual([]);
  expect(send).toHaveBeenCalledTimes(1);
});

it.each([true,false])("stops signed review obligation before R2, reservation and inference (trace %s)",async enabled=>{
  const {token,x}=await signed("announcement",{subject:{role:"employee",mfa:true,require_review:true}});
  const send=vi.fn();
  vi.stubGlobal("fetch",send);
  const res=await gateway.fetch(new Request("http://localhost/ai",{
    method:"POST",body:JSON.stringify({document_id:"announcement"}),
    headers:{"X-Label-JWS":token,"X-Demo-Trace":enabled?"1":"0"}
  }),{...env,LABEL_PUBLIC_X:x});
  const data=await res.json();
  expect(res.status).toBe(403);
  expect(data).toMatchObject({allow:false,error:"REVIEW_REQUIRED"});
  if(enabled) {
    expect(data.trace.comparison.v2).toBe(true);
    expect(data.trace.decision).toMatchObject({allow:true,obligations:{require_review:true}});
    expect(data.trace.steps[4].status).toBe("DENY");
    expect(data.trace.steps.slice(5).every((s:{status:string})=>s.status==="SKIP")).toBe(true);
  } else expect(data.trace).toBeUndefined();
  expect(get).not.toHaveBeenCalled();
  expect(claim).not.toHaveBeenCalled();
  expect(send).not.toHaveBeenCalled();
});

it("rejects requests above the per-request reserve before a D1 write",async()=>{
  const large = new TextEncoder().encode("x".repeat(200));
  const sha256=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",large)), b=>b.toString(16).padStart(2,"0")).join("");
  prepare.mockImplementationOnce(()=>({bind:()=>({first:async()=>({classification:"public",sha256})})}));
  get.mockResolvedValueOnce({size:large.length,arrayBuffer:async()=>large.buffer});
  const send=vi.fn();
  vi.stubGlobal("fetch",send);
  const res=await call({document_id:"announcement"},env,{sha256});
  expect(res.status).toBe(429);
  expect(await res.json()).toEqual({allow:false,error:"RESERVE_LIMIT"});
  expect(claim).not.toHaveBeenCalled();
  expect(send).not.toHaveBeenCalled();
});
