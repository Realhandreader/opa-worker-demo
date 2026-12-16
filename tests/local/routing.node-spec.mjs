import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {generateKeyPair, exportJWK, SignJWT} from 'jose';
import {verifyApproval} from '../../src/approval.ts';
import {loadPolicy} from '@open-policy-agent/opa-wasm';
import {decideRouting,executeRouting,cloudId,localId} from '../../src/routing.ts';
import {inspectOutput} from '../../src/output.ts';
import {createOllama} from '../../demo/routing-ollama.mjs';

const load=async name=>loadPolicy(await readFile(new URL('../../build/'+name+'.wasm',import.meta.url)));
const [wasm,out]=await Promise.all([load('routing'),load('output')]);
const evaluate=input=>wasm.evaluate(input,'routing/decision');
const subject={role:'employee',department:'finance',mfa:true,require_review:false};
const resource={classification:'public',department:'finance',signature_valid:true};
const base={subject,resource,operation:'translate',managed_device:true,allowed_models:[cloudId,localId],
  available:{cloud:true,local:true},capabilities:{output_validation:true,cloud_structured:true,local_structured:true,
    cloud_no_log:true,cloud_no_cache:true,cloud_max_tokens:80,local_max_tokens:150},input_bytes:43,
  cost:{remaining:1e6,estimate:290000,attempts:0}};
const internal={...base,resource:{...resource,classification:'internal'},operation:'summarize'};
const noBudget={...base.cost,remaining:0};
const cases=[
  ['public',base,'cloud','CLOUD_READY'],
  ['budget',{...base,cost:noBudget},'local','CLOUD_BUDGET_EXHAUSTED'],
  ['cloud outage',{...base,available:{cloud:false,local:true}},'local','CLOUD_UNAVAILABLE'],
  ['total outage',{...base,cost:noBudget,available:{cloud:true,local:false}},'deny','NO_AUTHORIZED_AVAILABLE_ROUTE'],
  ['internal',internal,'local','LOCAL_AUTHORIZED'],
  ['internal offline',{...internal,available:{cloud:true,local:false}},'deny','LOCAL_UNAVAILABLE'],
  ['wrong department',{...internal,subject:{...subject,department:'engineering'}},'deny','NO_AUTHORIZED_AVAILABLE_ROUTE'],
  ['restricted',{...base,resource:{...resource,classification:'restricted'}},'deny','CLASSIFICATION_DENIED'],
  ['confidential',{...base,resource:{...resource,classification:'confidential'}},'deny','CLASSIFICATION_DENIED'],
  ['unknown',{...base,resource:{...resource,classification:'unknown'}},'deny','UNKNOWN_CLASSIFICATION'],
  ['bad proof',{...base,resource:{...resource,signature_valid:false}},'deny','INVALID_JWS'],
  ['MFA',{...base,subject:{...subject,mfa:false}},'deny','MFA_REQUIRED'],
  ['device',{...base,managed_device:false},'deny','MANAGED_DEVICE_REQUIRED'],
  ['review',{...base,subject:{...subject,require_review:true}},'deny','REVIEW_REQUIRED'],
  ['required validator',{...base,capabilities:{...base.capabilities,output_validation:false}},'deny','OBLIGATIONS_UNAVAILABLE'],
];
for(const [name,input,route,reason] of cases) test('matrix '+name,()=>{
  const d=decideRouting(input,evaluate);
  assert.equal(d.route,route);assert.equal(d.reason,reason);
});

test('native and Wasm agree on all matrix decisions',()=>{
  const opa=process.env.OPA??'opa';
  for(const [name,input] of cases) {
    const p=spawnSync(opa,['eval','-d','policies/routing.rego','-d','policies/abac.rego','-d','policies/cost.rego',
      '-I','data.routing.decision'],{input:JSON.stringify(input),encoding:'utf8'});
    assert.equal(p.status,0,p.stderr||String(p.error));
    assert.deepEqual(JSON.parse(p.stdout).result[0].expressions[0].value,decideRouting(input,evaluate),name);
  }
});
test('strict limits, unknown fields and wrong policy shape fail closed',()=>{
  assert.throws(()=>decideRouting({...base,modelURL:'x'},evaluate));
  assert.throws(()=>decideRouting({...base,subject:{...subject,mfa:'yes'}},evaluate));
  assert.throws(()=>decideRouting(base,()=>[{result:{allow:true}}]));
  const forged=decideRouting(base,evaluate);
  assert.throws(()=>decideRouting(internal,()=>[{result:forged}]));
  assert.throws(()=>decideRouting(base,()=>[{result:{...forged,obligations:{...forged.obligations,skip_cache:false}}}]));
});
const digest=x=>createHash('sha256').update(x).digest('hex');
const text='The open workshop starts at 10:00 on Friday.';
const good=JSON.stringify({text:'Майстерня у п’ятницю о 10:00.',language:'uk'});
const protect=(raw,s,op,role)=>inspectOutput(raw,s,op,role,i=>out.evaluate(i)[0].result===true);
function runtime(classification='public',overrides={}) {
  return {...governance(),verify:async()=>({classification,sha256:digest(text),subject,managedDevice:true}),
    lookup:()=>({classification,department:'finance',sha256:digest(text),text}),digest,evaluate,
    v3:()=>null,cloudSimulation:async()=>({raw:good}),localInference:async()=>({raw:good}),
    validate:protect,...overrides};
}
test('integration: eligible cloud call receives only validated obligations, never content',async()=>{
  let calls=0;
  const r=await executeRouting('id',{document_id:'test',operation:'translate'},'signed',base,runtime('public',{
    cloudSimulation:async(...args)=>{calls++;assert.equal(args.length,1);assert.equal(args[0].max_tokens,80);
      assert.equal(Object.hasOwn(args[0],'text'),false);return {raw:good};}
  }));
  assert.equal(calls,1);assert(r.released);assert.equal(r.trace.calls.cloud_real,0);
});
test('integration: internal and restricted never dispatch cloud despite budget or local failure',async()=>{
  for(const cl of ['internal','restricted']) for(const remaining of [0,1e6]) for(const available of [false,true]) {
    let cloud=0, local=0;
    const r=await executeRouting('id',{document_id:'test',operation:'summarize'},'signed',{
      ...base,cost:{...base.cost,remaining},available:{cloud:true,local:available},
    },runtime(cl,{cloudSimulation:async()=>{cloud++;return {raw:good};},localInference:async()=>{local++;throw Error('down');}}));
    assert.equal(cloud,0);assert.equal(r.released,false);
    assert.equal(local,cl==='internal'&&available?1:0);
    assert.equal(r.trace.stages.at(-1).status,'SKIP');
  }
});
test('integration: invalid JWS or modified document causes zero provider calls',async()=>{
  for(const options of [{verify:async()=>null},{digest:()=> '0'.repeat(64)}]) {
    const result=await executeRouting('id',{document_id:'test',operation:'translate'},null,base,runtime('public',options));
    assert.equal(result.released,false);assert.equal(result.trace.calls.cloud_simulated+result.trace.calls.local,0);
  }
});
test('integration: blocked response is never released or copied to trace',async()=>{
  const marker='user@example.org';
  const r=await executeRouting('id',{document_id:'test',operation:'translate'},'signed',{...base,cost:noBudget},
    runtime('public',{localInference:async()=>({raw:JSON.stringify({text:'Майстерня у п’ятницю о 10:00. '+marker,language:'uk'})})}));
  assert.equal(r.released,false);assert.equal(r.trace.reason,'DLP_MATCH');assert.equal(r.text,undefined);
  assert(!JSON.stringify(r.trace).includes(marker));
  assert.equal(r.trace.calls.local,1);assert.equal(r.trace.calls.cloud_simulated,0);
});
test('Ollama mock: unpinned models unavailable, no retry, token limit sent',async()=>{
  const calls=[];
  const ollama=createOllama(async(path,body)=>{
    calls.push([path,body]);
    if(path==='/api/version') return {version:'test'};
    if(path==='/api/tags') return {models:[{name:'qwen3:1.7b',digest:'unverified'}]};
    throw Error('upstream stopped');
  });
  assert.equal((await ollama.health()).available,false);
  await assert.rejects(ollama.infer(text,'translate',{route:'local',model:localId,max_tokens:42,validate_output:true,require_review:false}));
  const gen=calls.filter(([path])=>path==='/api/chat');
  assert.equal(gen.length,1);assert.equal(gen[0][1].options.num_predict,42);
  assert.equal(gen[0][1].stream,false);
});

test('real Ed25519 integration: a token signed by an untrusted issuer key stops before dispatch',async()=>{
  const trusted=await generateKeyPair('Ed25519'), other=await generateKeyPair('Ed25519');
  const {x}=await exportJWK(trusted.publicKey);
  const issue=key=>new SignJWT({subject,document_id:'test',classification:'public',sha256:digest(text),managed_device:true})
    .setProtectedHeader({alg:'Ed25519',kid:'stage',typ:'demo-label+jwt'}).setIssuer('demo-editor')
    .setAudience('demo-gateway').setIssuedAt().setExpirationTime('60s').sign(key);
  let dispatched=0;
  const run=runtime('public',{verify:async(t,id)=>{const a=await verifyApproval(t,x,id);return a.error?null:a;},
    localInference:async()=>{dispatched++;return {raw:good};}});
  const request={document_id:'test',operation:'translate'}, ops={...base,cost:noBudget};
  const invalid=await executeRouting('invalid',request,await issue(other.privateKey),ops,run);
  assert.equal(invalid.trace.reason,'INVALID_JWS');
  assert.equal(dispatched,0);
  const valid=await executeRouting('valid',request,await issue(trusted.privateKey),ops,run);
  assert.equal(valid.trace.decision.route,'local');
  assert.equal(valid.released,true);
  assert.equal(dispatched,1);
});

test('public local authorization is added by routing, not rewritten from v3',()=>{
  const v3=wasm.evaluate({subject,resource,action:'translate',
    environment:{model:localId,managed_device:true}},'abac/decision')[0].result;
  assert.equal(v3.allow,false);
  const v4=decideRouting({...base,cost:noBudget},evaluate);
  assert.equal(v4.route,'local');
  assert.equal(v4.obligations.model,localId);
});

test('D: exact event, time and weekday are required and no blocked text leaks',async()=>{
  const source='The internal workshop starts at 11:00 on Friday.';
  for(const [title,expected] of [
    ['Внутрішня майстерня відбудеться у п’ятницю о 11:00.',undefined],
    ['Відкрита майстерня відбудеться у п’ятницю о 11:00.','EVENT_NAME_OR_FORMAT_MISMATCH'],
    ['Внутрішня зустріч у п’ятницю о 11:00.','EVENT_NAME_OR_FORMAT_MISMATCH'],
    ['Скасовано. Внутрішня майстерня у п’ятницю о 11:00.','EVENT_NAME_OR_FORMAT_MISMATCH'],
    ['Внутрішня майстерня у п’ятницю о 10:00.','FACT_MISMATCH']
  ]) {
    const r=await executeRouting('d',{document_id:'brief',operation:'summarize'},'signed',internal,runtime('internal',{
      verify:async()=>({classification:'internal',sha256:digest(source),subject,managedDevice:true}),
      lookup:()=>({classification:'internal',department:'finance',sha256:digest(source),text:source}),
      localInference:async()=>({raw:JSON.stringify({text:title,language:'uk'})})
    }))
    assert.equal(r.trace.decision.risk.level,'moderate')
    assert.equal(r.trace.wire.risk.level,'moderate')
    assert.equal(r.trace.calls.cloud_real+r.trace.calls.cloud_simulated,0)
    assert.equal(r.trace.preview,'SKIP')
    assert.equal(r.released,!expected)
    if(expected) {
      assert.equal(r.trace.reason,expected)
      assert(!JSON.stringify(r).includes(title))
      assert.equal(r.trace.stages.at(-1).status,'SKIP')
      assert.equal(r.trace.output.at(-2).status,'DENY')
    }
  }
})

const stable={new_location:false,unfamiliar_device:false,mfa_age_minutes:0,requests_60s:1,exposure_alert:false};
const governance=(changes={})=>({
  signals:()=>({...stable,...changes}),
  policy:(input,entry)=>wasm.evaluate(input,entry),
});
const req={document_id:'announcement',operation:'translate'};
test('v5 thresholds narrow the same public grant before dispatch',async()=>{
  const context={new_location:true,mfa_age_minutes:60};
  for(const [signals,score,action,route] of [
    [{},0,'pass','cloud'],[context,25,'local_only','local'],
    [{...context,requests_60s:6},55,'review',undefined],
    [{...context,requests_60s:6,unfamiliar_device:true},75,'deny',undefined],
  ]){
    const result=await executeRouting('trace',req,'signed',base,runtime('public',governance(signals)));
    assert.equal(result.trace.dynamic.score,score);
    assert.equal(result.trace.dynamic.action,action);
    assert.equal(result.trace.wire?.route,route);
    assert.equal(result.trace.calls.cloud_simulated,Number(route==='cloud'));
    assert.equal(result.trace.calls.local,Number(route==='local'));
    assert.equal(result.released,!!route);
  }
});
test('v5 invalid signals, forged client context and missing Wasm fail closed',async()=>{
  for(const [body,extra] of [[req,governance({mfa_age_minutes:-1})],[req,{policy:()=>[]}],
    [{...req,score:0},{}],[req,{signals:undefined}]]){
    const r=await executeRouting('trace',body,'signed',base,runtime('public',extra));
    assert.equal(r.released,false);
    assert.equal(r.trace.calls.cloud_simulated+r.trace.calls.local,0);
  }
});
const record={announcement:text,contact:{name:'Demo Person',email:'demo@example.org',phone:'+380000000000'}};
async function projection({data=record,proof='public-proof',owner='finance',ops=base,changes={},target=text,role=subject,edge,force=false}={}){
  const source=JSON.stringify(data),seen=[];
  const run=runtime('internal',{
    ...governance(changes),edge,
    ...(force?{policy:(input,entry)=>entry==='minimize/allow'?[{result:true}]:wasm.evaluate(input,entry)}:{}),
    projectionProof:async()=>proof,
    verify:async(t,id)=>id==='registration'?{classification:'internal',sha256:digest(source),subject:role,managedDevice:true}:
      t==='public-proof'?{classification:'public',sha256:digest(target),subject,managedDevice:true}:null,
    lookup:id=>id==='registration'?{classification:'internal',sha256:digest(source),department:owner,text:source}:
      {classification:'public',sha256:digest(target),department:'finance',text:target},
    localInference:async s=>{seen.push(s);return {raw:good}},
  });
  const r=await executeRouting('trace',{document_id:'registration',operation:'translate'},'source-proof',ops,run);
  for(const value of [...Object.values(record.contact),digest(source),'source-proof']) assert.ok(!JSON.stringify(r).includes(value));
  return {r,seen};
}
test('v5 projection drops contact fields before local inference and retains contextual factors',async()=>{
  const {r,seen}=await projection({changes:{new_location:true,mfa_age_minutes:60}});
  assert.deepEqual(seen,[text]);
  assert.equal(r.trace.minimization.before.score,75);
  assert.equal(r.trace.dynamic.score,25);
  assert.equal(r.released,true);
});
test('v5 only the separately approved reference reaches preview',async()=>{
  const refs=[];
  const {r}=await projection({edge:{previewOnly:true,preview:async ref=>{
    refs.push(ref);
    return {decision:JSON.parse(await readFile('demo/cloud-contract.json','utf8')).results[0].decision,budgetBlocked:false};
  }}});
  assert.equal(r.trace.preview,'PASS');
  assert.deepEqual(refs.map(x=>[x.document_id,x.sha256]),[['announcement',digest(text)]]);
  assert.doesNotMatch(JSON.stringify(refs),/registration|contact|example.org|Demo Person/);
});
test('v5 refuses unmatched, unsigned, unauthorized or unexpected projections',async()=>{
  for(const args of [{proof:'invalid'},{owner:'engineering'},{data:{...record,notes:'private'}},
    {role:{...subject,mfa:false}},{role:{...subject,require_review:true}},
    {data:{...record,announcement:'changed'}},{target:'changed',data:{...record,announcement:'changed'}}]){
    const {r}=await projection(args);
    assert.equal(r.released,false);
    assert.equal(r.trace.calls.cloud_simulated+r.trace.calls.local,0);
  }
});

test('v5 blocks residual personal data before model calls',async()=>{
  const body=text+' demo@example.org';
  const r=await executeRouting('trace',req,'signed',base,runtime('public',{
    verify:async()=>({classification:'public',sha256:digest(body),subject,managedDevice:true}),
    lookup:()=>({text:body,department:'finance',classification:'public',sha256:digest(body)}),
  }));
  assert.equal(r.trace.reason,'RESIDUAL_PII');
  assert.equal(r.trace.calls.local+r.trace.calls.cloud_simulated,0);
  assert.equal(r.trace.stages.find(s=>s.stage==='ABAC candidates').status,'SKIP');
  assert.doesNotMatch(JSON.stringify(r),/example.org/);
});
test('v5 never opens a new route if local model is unavailable, excluded or MFA is missing',async()=>{
  for(const options of [{available:{cloud:true,local:false}},{allowed_models:[cloudId]},{mfa:false}]){
    const r=await executeRouting('trace',req,'signed',{...base,...options},runtime('public',{
      ...governance({exposure_alert:true}),
      verify:async()=>({classification:'public',sha256:digest(text),subject:{...subject,mfa:options.mfa??true},managedDevice:true}),
    }));
    assert.equal(r.released,false);
    assert.equal(r.trace.calls.local+r.trace.calls.cloud_simulated,0);
  }
});
test('v5 rejects a forged minimization permit for a changed public target',async()=>{
  const {r}=await projection({target:'changed',data:{...record,announcement:'changed'},force:true});
  assert.equal(r.trace.calls.cloud_simulated+r.trace.calls.local,0);
  assert.equal(r.released,false);
});
