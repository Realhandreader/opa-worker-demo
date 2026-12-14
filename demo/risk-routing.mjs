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
const onlyD=process.argv.includes('--internal-only');
if(onlyD&&(!process.argv.includes('--live')||hybrid)) throw Error('Use --live --internal-only');
if ((execute||show)&&!hybrid || process.argv.slice(2).some(a=>!['--auto','--live','--hybrid','--execute','--show','--internal-only'].includes(a)))
  throw Error('Use --hybrid [--execute] [--show] [--auto]');
const live=hybrid||process.argv.includes('--live');
const rl=process.stdin.isTTY&&!process.argv.includes('--auto')&&createInterface({input:process.stdin,output:process.stdout});
const digest=text=>createHash('sha256').update(text).digest('hex');
const text='The open workshop starts at 10:00 on Friday.';
const internalText='The internal workshop starts at 11:00 on Friday.';
const docs=new Map([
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
const runtime={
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
    const id=s.internal?'brief':'announcement';
    const result=await coordinateRouting(randomUUID(),{document_id:id,operation:s.internal?'summarize':'translate'},await signed(id),{
      allowed_models:[cloudId,localId],available:{cloud:true,local:health.available&&s.local},
      capabilities:{output_validation:true,cloud_no_log:true,cloud_no_cache:true,cloud_structured:true,
        local_structured:true,cloud_max_tokens:80,local_max_tokens:150},
      cost:{remaining:s.remaining,attempts:0,estimate:reserve(docs.get(id).text)},
    },runtime);
    printRoutingTrace(result.trace);
    if(result.released) console.log('  RELEASED · '+result.text);
    else console.log('  '+result.trace.reason);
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
