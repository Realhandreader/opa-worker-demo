import {it,expect,vi} from "vitest";
import {SignJWT,generateKeyPair,exportJWK} from "jose";
import edge from "../../src/cloud-worker";
import {router,examples} from "../../src/cloud-route";

it("runs the synthetic decision matrix without bindings",async()=>{
  const res=await edge.fetch(new Request("https://test/v1/routing"),{});
  const data=await res.json();
  expect(data.simulation).toBe(true);
  expect(data.results.map((r:any)=>r.decision.route)).toEqual([
    "cloud","local","local","deny","local",...Array(10).fill("deny")
  ]);
});
it("keeps protected content out of cloud in all availability states",async()=>{
  const run=await router();
  for (const sample of [examples().internal,examples().wrong_team,examples().restricted,examples().confidential])
    for (const budget_available of [true,false]) for (const local_available of [true,false]) {
      const r=run({...sample,state:{...sample.state,budget_available,local_available}});
      expect(r.eligible.cloud).toBe(false);
      expect(r.route).not.toBe("cloud");
    }
});
async function setup(peer=false) {
  const {privateKey,publicKey}=await generateKeyPair("Ed25519");
  const sha256="c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84";
  const bytes=new TextEncoder().encode("The open workshop starts at 10:00 on Friday.");
  const run=vi.fn(async()=>({response:JSON.stringify({text:"Майстерня у п’ятницю о 10:00.",language:"uk"}),usage:{prompt_tokens:90,completion_tokens:30}}));
  const claim=vi.fn(async()=>({writes:1,reserved:291873,day:"2026-12-14"}));
  const row={classification:"public",sha256,writes:0,reserved:0};
  const prepare=vi.fn((sql:string)=>({bind:()=>({first:sql.startsWith("SELECT")?async()=>row:claim})}));
  const env={MODE:"edge",GATEWAY_ID:"demo-budget-gateway",LABEL_PUBLIC_X:(await exportJWK(publicKey)).x,
    AI:{run} as unknown as Ai,LABELS:{prepare} as unknown as D1Database,
    DOCS:{get:async()=>({size:bytes.length,arrayBuffer:async()=>bytes.buffer})} as unknown as R2Bucket};
  if (peer) Object.assign(env,{POP_PUBLIC_X:env.LABEL_PUBLIC_X,
    LABEL_PUBLIC_X:(await exportJWK((await generateKeyPair("Ed25519")).publicKey)).x});
  async function call(path:string,aud:string,extra={},claims={}) {
    const token=await new SignJWT({document_id:"announcement",classification:"public",sha256,
      subject:{role:"employee",mfa:true},managed_device:true,...claims})
      .setProtectedHeader({alg:"Ed25519",kid:"stage",typ:"demo-label+jwt"})
      .setIssuer("demo-editor").setAudience(aud).setIssuedAt().setExpirationTime("40s").sign(privateKey);
    const body=JSON.stringify({document_id:"announcement",...extra});
    return edge.fetch(new Request("https://test"+path,{method:"POST",headers:{
      "Content-Length":String(body.length),"X-Label-JWS":token,"X-Demo-Trace":"1"},body}),env);
  }
  return {call,run,claim,row,prepare};
}
it("separates preview and execution, rejects caller state",async()=>{
  const {call,run,claim,prepare}=await setup();
  expect((await call("/ai","risk-preview")).status).toBe(403);
  expect((await call("/ai","risk-execute",{local_available:true})).status).toBe(400);
  expect(prepare).not.toHaveBeenCalled();
  const data=await (await call("/v1/route","risk-preview")).json();
  expect(data.decision.route).toBe("cloud");
  expect(run).not.toHaveBeenCalled();
  expect(claim).not.toHaveBeenCalled();
});
it("does not execute or write with exhausted shared D1 quota",async()=>{
  const {call,row,run,claim}=await setup();
  row.writes=30;
  const data=await (await call("/v1/route","risk-preview")).json();
  expect(data.decision.route).toBe("deny");
  expect((await call("/ai","risk-execute")).status).toBe(429);
  expect(run).not.toHaveBeenCalled();
  expect(claim).not.toHaveBeenCalled();
});
it("reserves then invokes the bound gateway exactly once and validates output",async()=>{
  const {call,run,claim}=await setup();
  const res=await call("/ai","risk-execute");
  expect(res.status).toBe(200);
  const data=await res.json();
  expect(data.trace.routing.route).toBe("cloud");
  expect(data.trace.cost.tokens).toBe(120);
  expect(claim).toHaveBeenCalledTimes(1);
  expect(run).toHaveBeenCalledTimes(1);
  expect(run).toHaveBeenCalledWith(expect.any(String),expect.objectContaining({max_tokens:80}),
    expect.objectContaining({gateway:{id:"demo-budget-gateway",collectLog:false,skipCache:true}}));
});

it.each([
  [{language:"uk",text:"Майстерня у п’ятницю о 10:00."},200],
  [{language:"uk",text:"Майстерня у п’ятницю о 14:00."},403],
  [{language:"uk",text:"Майстерня у п’ятницю о 10:00.",extra:1},403],
])("checks decoded Workers AI JSON output %j",async(response,status)=>{
  const {call,run}=await setup();
  run.mockResolvedValueOnce({response:response as unknown as string,usage:{prompt_tokens:90,completion_tokens:30}});
  const res=await call("/ai","risk-execute");
  expect(res.status).toBe(status);
  const body=await res.json();
  expect(body.trace.routeState.local_available).toBe(false);
  if(status!==200) expect(JSON.stringify(body)).not.toContain(response.text);
});

it("requires a trace-bound peer signature and the pinned announcement hash",async()=>{
  const {call,run,claim,prepare}=await setup(true);
  const trace_id=crypto.randomUUID();
  for(const claims of [{},{trace_id:"invalid"},{trace_id,sha256:"f".repeat(64)}])
    expect((await call("/v1/route","risk-preview",{},claims)).status).toBe(403);
  expect(prepare).not.toHaveBeenCalled();
  const r=await call("/v1/route","risk-preview",{},{trace_id});
  expect((await r.json()).trace_id).toBe(trace_id);
  expect(run).not.toHaveBeenCalled();
  expect(claim).not.toHaveBeenCalled();
  const live=await call("/ai","risk-execute",{},{trace_id});
  expect((await live.json()).trace.id).toBe(trace_id);
  expect(run).toHaveBeenCalledTimes(1);
});
