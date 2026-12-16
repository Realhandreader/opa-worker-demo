// No cloud transport unless --hybrid is explicit. Execution also requires --execute.
import {createEdge} from './routing-edge.mjs';
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {createInterface} from 'node:readline/promises';
import {generateKeyPair,exportJWK,SignJWT} from 'jose';
import {loadPolicy} from '@open-policy-agent/opa-wasm';
import {verifyApproval} from '../src/approval.ts';
import {readObligations} from '../src/obligations.ts';
import {estimate} from '../src/cost.ts';
import {inspectOutput,instructions} from '../src/output.ts';
import {coordinateRouting,cloudId,localId} from '../src/routing.ts';
import {createOllama,registry} from './routing-ollama.mjs';
import {printRoutingTrace} from './trace.mjs';

const hybrid=process.argv.includes('--hybrid');
const execute=process.argv.includes('--execute');
const show=process.argv.includes('--show');
const v5=process.argv.includes('--v5');
const onlyD=process.argv.includes('--internal-only');
if(v5&&(onlyD||show)) throw Error("Choose one scenario set");
if(onlyD&&(!process.argv.includes('--live')||hybrid)) throw Error('Use --live --internal-only');
if ((execute||show)&&!hybrid || process.argv.slice(2).some(a=>!['--auto','--live','--hybrid','--execute','--show','--internal-only','--v5'].includes(a)))
  throw Error('Use --hybrid [--execute] [--show] [--auto]');
const live=hybrid||process.argv.includes('--live');
const rl=process.stdin.isTTY&&!process.argv.includes('--auto')&&createInterface({input:process.stdin,output:process.stdout});
const digest=text=>createHash('sha256').update(text).digest('hex');
const text='The open workshop starts at 10:00 on Friday.';
const internalText='The internal workshop starts at 11:00 on Friday.';
const registration=JSON.stringify({announcement:text,
  contact:{name:'Demo Person',email:'demo@example.org',phone:'+380000000000'}});
const docs=new Map([
  ['registration',{classification:'internal',department:'finance',sha256:digest(registration),text:registration}],
  ['announcement',{classification:'public',department:'finance',sha256:digest(text),text}],
  ['brief',{classification:'internal',department:'finance',sha256:digest(internalText),text:internalText}]
]);
const fixture=JSON.stringify({text:'Відкрита майстерня починається у п’ятницю о 10:00.',language:'uk'});
const wasm=async name=>loadPolicy(await readFile(new URL('../build/'+name+'.wasm',import.meta.url)));
const [routing,output]=await Promise.all([wasm('routing'),wasm('output')]);
const {publicKey,privateKey}=await generateKeyPair('Ed25519');
const {x}=await exportJWK(publicKey);
let token,issued=0,lastId;
async function signed(id) {
  const doc=docs.get(id);
  if(id===lastId && token && Date.now()-issued<45000) return token;
  lastId=id;
  issued=Date.now();
  token=await new SignJWT({classification:doc.classification,sha256:doc.sha256,document_id:id,
    subject:{role:'employee',department:'finance',mfa:true,require_review:false},managed_device:true})
    .setProtectedHeader({alg:'Ed25519',kid:'stage',typ:'demo-label+jwt'}).setIssuer('demo-editor')
    .setAudience('demo-gateway').setIssuedAt().setExpirationTime('60s').sign(privateKey);
  return token;
}
const ollama=createOllama();
console.log('Risk-Based AI Routing · '+(onlyD?'OLLAMA ONLY · INTERNAL':hybrid?(execute?'SIGNED CLOUD + OLLAMA':'PREVIEW ONLY · NO INFERENCE'):
  live?'OLLAMA LOOPBACK + CLOUD SIMULATION':'FULLY OFFLINE FIXTURES'));
const bytes=s=>Buffer.byteLength(s,'utf8');
const reserve=source=>estimate(bytes(source)+bytes('Translate the user text. '+instructions)+128,80);
const scenes=[
  {name:'A · Бюджет доступний',remaining:1_000_000,local:true,route:'cloud',reason:'CLOUD_READY'},
  {name:'B · Бюджет вичерпано',remaining:0,local:true,route:'local',reason:'CLOUD_BUDGET_EXHAUSTED'},
  {name:'C · Бюджет вичерпано, локальна модель умовно недоступна',remaining:0,local:false,route:'deny',reason:'NO_AUTHORIZED_AVAILABLE_ROUTE'},
];
const sceneD={name:'D · Внутрішній підсумок · без хмарного preview',remaining:10_000_000,local:true,
  internal:true,route:'local',reason:'LOCAL_AUTHORIZED'};
if(onlyD) scenes.splice(0,scenes.length,sceneD);
if(hybrid) {
  scenes[0]={name:'A · Публічний переклад · реальний бюджет D1',remaining:10_000_000,local:true};
  if(!show) scenes.length=1;
  else scenes.push(sceneD);
}
// One public projection, at most one cloud execute. Additional signals in
// the stage scenes are synthetic and come from the executor, never the body.
const activity=[];
const elevated={new_location:true,mfa_age_minutes:60};
if(v5) {
  const record={document:'registration',remaining:10_000_000,local:true};
  scenes.splice(0,scenes.length,
    {...record,name:'E · Реєстрація → погоджений анонс · звичайна сесія',score:0,route:'cloud'},
    {...record,name:'F · Нова локація та MFA годину тому',signals:elevated,score:25,route:'local'},
    {...record,name:'G · Додатково 6 запитів за хвилину',signals:{...elevated,requests_60s:6},score:55,route:'review'},
    {...record,name:'H · Додатково незнайомий пристрій',signals:{...elevated,requests_60s:6,unfamiliar_device:true},score:75,route:'deny'});
  console.log('v5 · Синтетичні сигнали · Окремий підпис публічного анонсу');
}
const runtime={
  policy:(input,entry)=>routing.evaluate(input,entry),
  projectionProof:()=>signed('announcement'),
  ...(hybrid?{edge:createEdge({previewOnly:!execute})}:{}),
  verify:async(t,id)=>{const a=await verifyApproval(t,x,id);return a.error?null:a;},
  lookup:id=>docs.get(id),
  digest,evaluate:i=>routing.evaluate(i,'routing/decision'),
  v3:i=>readObligations(routing.evaluate(i,'abac/decision')),
  cloudSimulation:async()=>({raw:fixture,simulated:true}),
  localInference:live?async(...args)=>{if(!(await ollama.health()).available) throw Error('Local model changed');return ollama.infer(...args)}:async()=>({raw:fixture,simulated:true}),
  validate:(raw,source,op,role)=>inspectOutput(raw,source,op,role,i=>{
    const result=output.evaluate(i);
    if(result.length!==1||typeof result[0]?.result!=='boolean') throw Error('Invalid output policy');
    return result[0].result;
  }),
};
try {
  for(const s of scenes) {
    console.log('\n'+s.name);
    if(rl) await rl.question('Спрогнозуй CLOUD / LOCAL / DENY, тоді натисни Enter: ');
    const health=live&&s.local?await ollama.health():{available:!live&&s.local};
    const id=s.document??(s.internal?'brief':'announcement');
    const now=Date.now();
    while(activity.length&&activity[0]<=now-60_000) activity.shift();
    activity.push(now);
    const signals=()=>({new_location:false,unfamiliar_device:false,exposure_alert:false,
      mfa_age_minutes:0,requests_60s:activity.length,...s.signals});
    const result=await coordinateRouting(randomUUID(),{document_id:id,operation:s.internal?'summarize':'translate'},await signed(id),{
      allowed_models:[cloudId,localId],available:{cloud:true,local:health.available&&s.local},
      capabilities:{output_validation:true,cloud_no_log:true,cloud_no_cache:true,cloud_structured:true,
        local_structured:true,cloud_max_tokens:80,local_max_tokens:150},
      cost:{remaining:s.remaining,attempts:0,estimate:reserve(id==='registration'?text:docs.get(id).text)},
    },{...runtime,signals});
    printRoutingTrace(result.trace);
    if(result.released) console.log('  RELEASED · '+result.text);
    else console.log('  '+result.trace.reason);
    if(v5) {
      assert.equal(result.trace.dynamic?.score,s.score);
      if(s.route==='review'||s.route==='deny'){
        assert.equal(result.trace.reason,s.route==='review'?'RISK_REVIEW_REQUIRED':'RISK_DENIED');
        assert.equal(result.trace.calls.cloud_real+result.trace.calls.cloud_simulated+result.trace.calls.local,0);
        assert.equal(result.trace.preview,'SKIP');
        continue;
      }
      if(s.route==='local') assert.equal(result.trace.preview,'SKIP');
      if(!hybrid&&!live) {
        assert.equal(result.trace.wire?.route,s.route);
        assert.equal(result.released,true);
        continue;
      }
      if(!result.trace.decision?.allow||((execute||!hybrid)&&!result.released))process.exitCode=1;
      continue;
    }
    if(onlyD) {
      assert.equal(result.trace.calls.cloud_real+result.trace.calls.cloud_simulated,0);
      assert.equal(result.trace.preview,'SKIP');
      if(!result.released) process.exitCode=1;
      continue;
    }
    if(hybrid) {
      if(result.trace.preview==='ERROR') console.error('Перевірте наявність і реєстрацію окремого ключа, доступ до Worker та ID трасування.');
      if(!result.trace.decision || ['ERROR','DENY'].includes(result.trace.preview) ||
          (execute && result.trace.decision.allow && !result.released)) process.exitCode=1;
      continue;
    }
    if(live&&s.local&&!health.available) process.exitCode=1;
    assert.equal(result.trace.calls.cloud_real,0);
    if(!live||health.available) {
      assert.equal(result.trace.decision?.route,s.route);
      assert.equal(result.trace.reason,s.reason);
      assert.equal(result.released,s.route!=='deny');
    }
  }
} finally {rl?.close();}
