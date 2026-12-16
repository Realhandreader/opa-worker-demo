import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {loadPolicy} from '@open-policy-agent/opa-wasm';
import {cloudId,localId,coordinateRouting,decideRouting,toRoutingV1,parseRoutingV1} from '../../src/routing.ts';

const fixture=JSON.parse(await readFile(new URL('../../demo/cloud-contract.json',import.meta.url),'utf8'));
const local=await loadPolicy(await readFile(new URL('../../build/routing.wasm',import.meta.url)));
const expectedNames=['public','budget','offline','exhausted','internal','local_down','wrong_team','confidential','restricted',
  'invalid_signature','no_mfa','unmanaged','unknown','review','output_down'];
assert.equal(fixture.simulation,true);
assert.equal(fixture.inference_calls,0);
assert.deepEqual(fixture.results.map(x=>x.scenario),expectedNames);
const evaluate=input=>local.evaluate(input,'routing/decision');
const at=name=>fixture.results.find(x=>x.scenario===name);
const adapt=i=>({
  subject:i.subject,
  resource:{...i.resource,department:i.resource.department??'finance'},
  operation:i.action,managed_device:i.environment.managed_device,
  allowed_models:[...(i.environment.model===cloudId?[cloudId]:[]),...(i.environment.local_model===localId?[localId]:[])],
  available:{local:i.state.local_available,cloud:i.state.cloud_available},
  capabilities:{output_validation:i.state.output_ready,cloud_no_log:true,cloud_no_cache:true,cloud_structured:true,
    local_structured:true,local_max_tokens:150,cloud_max_tokens:80},
  input_bytes:43,cost:{attempts:0,remaining:i.state.budget_available?1e6:0,estimate:290000},
});
let cloud;
if(process.env.VERIFY_CLOUD_ARTIFACT==='1') {
  cloud=await loadPolicy(await readFile(new URL('../../build/cloud_route.wasm',import.meta.url)));
}
for(const {scenario,input,decision} of fixture.results) test('routing.v1: '+scenario,()=>{
  const localInput=adapt(input);
  const localDecision=decideRouting(localInput,evaluate);
  assert.equal(localDecision.risk.level,decision.risk.level);
  const wire=toRoutingV1(localDecision,localInput);
  assert.deepEqual(wire,parseRoutingV1(decision));
  if(cloud) {
    const entries=cloud.evaluate(input);
    assert.equal(entries.length,1);
    assert.deepEqual(parseRoutingV1(entries[0].result),wire);
  }
});
const text='The open workshop starts at 10:00 on Friday.';
const digest=x=>createHash('sha256').update(x).digest('hex');
function runtime(input,overrides) {
  return {
    verify:async()=>({classification:input.resource.classification,sha256:digest(text),subject:input.subject,
      managedDevice:input.environment.managed_device}),
    lookup:()=>({classification:input.resource.classification,department:input.resource.department??'finance',sha256:digest(text),text}),
    signals:()=>({new_location:false,unfamiliar_device:false,exposure_alert:false,mfa_age_minutes:0,requests_60s:1}),
    policy:(input,entry)=>local.evaluate(input,entry),
    digest,evaluate,v3:()=>null,validate:()=>({allow:true,text:'approved fixture'}),
    cloudSimulation:async()=>({raw:'synthetic'}),localInference:async()=>({raw:'synthetic'}),
    ...overrides,
  };
}
test('non-public identifiers and bytes never reach preview or cloud execution, even when Ollama fails',async()=>{
  let previews=0,cloudCalls=0;
  for(const caseName of ['internal','local_down','wrong_team','restricted','confidential','unknown']) {
    const input=at(caseName).input;
    for(const budget of [0,1e6]) {
      const op=adapt(input);
      op.cost.remaining=budget;
      const r=await coordinateRouting('trace',{document_id:'fixture',operation:input.action},'proof',op,runtime(input,{
        cloudPreview:async()=>{previews++;return at('public').decision;},
        cloudSimulation:async()=>{cloudCalls++;return {raw:'not allowed'};},
        localInference:async()=>{throw Error('Ollama unavailable');},
      }));
      assert.equal(r.released,false);assert.equal(r.trace.preview,'SKIP');
    }
  }
  assert.equal(previews,0);assert.equal(cloudCalls,0);
});
test('public preview is metadata only and is guarded by JWS, hash and local policy',async()=>{
  const {input,decision}=at('public');
  const req={document_id:'announcement',operation:'translate'};
  const ops=adapt(input);
  const requests=[];
  const hook={cloudPreview:async(...args)=>{requests.push(args);return decision;}};
  const good=await coordinateRouting('trace',req,'private-proof',ops,runtime(input,hook));
  assert.equal(good.released,true);
  assert.deepEqual(good.trace.wire,decision);
  assert.deepEqual(requests,[[{document_id:'announcement'}]]);
  assert.equal(good.trace.calls.cloud_real,0);
  for(const override of [{verify:async()=>null},{digest:()=> '0'.repeat(64)}]) {
    const denied=await coordinateRouting('trace',req,'private-proof',ops,runtime(input,{...hook,...override}));
    assert.equal(denied.released,false);
  }
  assert.equal(requests.length,1);
});
test('preview malformed, denied or unavailable cannot start inference or fallback',async()=>{
  const {input}=at('public');
  let dispatches=0;
  for(const cloudPreview of [async()=>({allow:true}),async()=>at('exhausted').decision,
    async()=>{throw Error('timeout');}]) {
    const r=await coordinateRouting('trace',{document_id:'announcement',operation:'translate'},'proof',adapt(input),
      runtime(input,{cloudPreview,cloudSimulation:async()=>{dispatches++;return {raw:'no'};},
        localInference:async()=>{dispatches++;return {raw:'no'};}}));
    assert.equal(r.released,false);
    assert.equal(r.trace.stages.at(-1).status,'SKIP');
  }
  assert.equal(dispatches,0);
});

import {createEdge} from '../../demo/routing-edge.mjs'
import {generateKeyPair,jwtVerify} from 'jose'
import {randomUUID} from 'node:crypto'

async function combined({scenario='public',previewOnly=false,exhausted=false,fail='',attempts=0}={}) {
  const {privateKey,publicKey}=await generateKeyPair('Ed25519')
  const {input}=at(scenario)
  const id=randomUUID()
  const paths=[]
  const ops=adapt(input)
  ops.cost.attempts=attempts
  const send=async(url,opts)=>{
    const path=new URL(url).pathname
    paths.push(path)
    const preview=path==='/v1/route'
    const {payload}=await jwtVerify(opts.headers['X-Label-JWS'],publicKey,
      {issuer:'demo-editor',audience:preview?'risk-preview':'risk-execute'})
    assert.equal(payload.trace_id,id)
    assert.equal(opts.redirect,'error')
    assert.deepEqual(JSON.parse(opts.body),{document_id:'announcement'})
    assert(!JSON.stringify(opts).includes('private-proof'))
    const routing=at(exhausted?'exhausted':'public').decision
    const trace={id:fail==='id'?randomUUID():id,routing,routeState:{cloud_available:true,
      local_available:false,output_ready:true,budget_available:!exhausted}}
    if(preview) return Response.json({preview:true,trace_id:id,decision:routing,trace,
      inference_calls:0,reserve_nusd:fail==='cost'?999:ops.cost.estimate})
    if(fail==='timeout') throw Error('timeout')
    return Response.json({allow:true,mode:'cloudflare',response:'Майстерня у п’ятницю о 10:00.',trace:{...trace,
      cost:{http:200,decision:{allow:true},reserve:ops.cost.estimate,db:{writes:1,reserved:290000},estimated:90333,tokens:121},
      output:[{stage:'OPA · output/allow',status:fail==='output'?'DENY':'ALLOW'},
        {stage:'Release to terminal',status:'PASS'}]}})
  }
  const edge=createEdge({previewOnly,key:privateKey,send,origin:"https://router.example.invalid"})
  const r=await coordinateRouting(id,{document_id:'announcement',operation:input.action},'private-proof',ops,
    runtime(input,{edge,validate:()=>({allow:fail!=='local-output',text:'safe'})}))
  return {paths,...r}
}
test('same signed trace ID for both audiences, one cloud dispatch and local validation',async()=>{
  const r=await combined()
  assert.deepEqual(r.paths,['/v1/route','/ai'])
  assert(r.released)
  assert.equal(r.trace.cloud_spend_nusd,90333)
  assert.equal(r.trace.calls.cloud_real,1)
  assert.equal(r.trace.calls.cloud_simulated,0)
})
test('preview-only never calls either executor',async()=>{
  const r=await combined({previewOnly:true})
  assert.deepEqual(r.paths,['/v1/route'])
  assert(!r.released)
  assert.equal(r.trace.calls.local,0)
})
test('verified D1 exhaustion causes a fresh local decision before dispatch',async()=>{
  const r=await combined({exhausted:true})
  assert.deepEqual(r.paths,['/v1/route'])
  assert.equal(r.trace.wire.reason,'CLOUD_BUDGET_EXHAUSTED')
  assert.equal(r.trace.calls.local,1)
  assert(r.released)
})
test('both routes respect 30 test attempts',async()=>{
  assert.equal((await combined({attempts:29})).trace.calls.cloud_real,1)
  const r=await combined({attempts:30})
  assert.deepEqual(r.paths,[])
  assert.equal(r.trace.calls.local,1)
})
test('nonpublic inputs never reach the integrated transport',async()=>{
  for(const scenario of ['internal','wrong_team','restricted','local_down','confidential','unknown','review','no_mfa']) {
    const r=await combined({scenario})
    assert.deepEqual(r.paths,[])
    assert.equal(r.released,scenario==='internal')
  }
})
test('no retry or second route after mismatch, timeout or either output rejection',async()=>{
  for(const fail of ['id','cost','timeout','output','local-output']) {
    const r=await combined({fail})
    assert(!r.released)
    assert.equal(r.trace.calls.local,0)
    assert.deepEqual(r.paths,['id','cost'].includes(fail)?['/v1/route']:['/v1/route','/ai'])
    assert(!JSON.stringify(r).includes('Майстерня'))
  }
})

import {createOllama,registry} from '../../demo/routing-ollama.mjs'
import {inspectOutput} from '../../src/output.ts'
test('hybrid A/B/C/D uses the pinned Ollama adapter only before dispatch and rechecks output',async()=>{
  const output=await loadPolicy(await readFile(new URL('../../build/output.wasm',import.meta.url)))
  const dispatches=[]
  const ollama=createOllama(async(path,body)=>{
    if(path==='/api/version') return {version:'test'}
    if(path==='/api/tags') return {models:[{name:registry[1].tag,digest:registry[1].digest}]}
    assert.equal(path,'/api/chat')
    assert.equal(body.model,registry[1].tag)
    assert.equal(body.options.num_predict,150)
    dispatches.push('ollama')
    return {done:true,done_reason:'stop',prompt_eval_count:100,eval_count:23,message:{content:raw}}
  })
  const raw=JSON.stringify({text:'Майстерня у п’ятницю о 10:00.',language:'uk'})
  const edge={previewOnly:false,preview:async()=>{
    dispatches.push('preview')
    return {decision:at('public').decision,budgetBlocked:false}
  },execute:async()=>{dispatches.push('execute');return {raw,estimated:90333,tokens:121,writes:1,reserved:290000}}}
  for(const [scenario,route] of [['public','cloud'],['budget','local'],['exhausted','deny'],['internal','local']]){
    const {input}=at(scenario)
    const ops=adapt(input)
    ops.available.local=ops.available.local&&(await ollama.health()).available
    const r=await coordinateRouting(randomUUID(),{document_id:scenario==='internal'?'brief':'announcement',
      operation:input.action},'local-proof',ops,runtime(input,{
        edge,localInference:(...args)=>ollama.infer(...args),
        validate:(value,doc,op,role)=>inspectOutput(value,doc,op,role,i=>output.evaluate(i)[0].result)
      }))
    assert.equal(r.trace.wire.route,route)
    assert.equal(r.released,route!=='deny')
    if(route==='local') assert.equal(r.trace.usage.completion_tokens,23)
  }
  assert.deepEqual(dispatches,['preview','execute','ollama','ollama'])
})
