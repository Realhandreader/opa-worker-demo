const color = process.stdout.isTTY && !process.env.NO_COLOR
const paint = (n,s) => color ? '\x1b['+n+'m'+s+'\x1b[0m' : s
export const verdict = value => value ? paint(32,'ALLOW') : paint(31,'DENY ')
export function printTrace({budget,routeState,routing,decision,cost,id,steps,comparison,output=[],cloudDlp,inferenceIndex=7}) {
  console.log('\n  DECISION TRACE   '+id.slice(0,8))
  for (const [i,{stage,status}] of [...steps,...output].entries()) {
    if (i===0) console.log('  INPUT')
    if (stage==="OPA · cost/decision") console.log('  COST GOVERNANCE')
    if (i===inferenceIndex) console.log('  INFERENCE  ·  Cloud DLP '+ (cloudDlp ?? 'N/A'))
    if (i===steps.length) console.log('  OUTPUT')
    const line = '  '+String(i+1).padStart(2,'0')+'   '+stage.padEnd(40)+status
    console.log(paint(({SKIP:90,ALLOW:32,PASS:32,STOP:33,DENY:31,FAIL:31,ERROR:31})[status],line))
  }
  if (routing) {
    const {risk,eligible,route,reason}=routing
    console.log('  Risk · '+risk.level+'   eligible cloud='+eligible.cloud+' local='+eligible.local)
    if (routeState) console.log('  Available · cloud='+routeState.cloud_available+' local='+routeState.local_available+' budget='+routeState.budget_available)
    console.log('  Route · '+route.toUpperCase()+'   '+reason)
  }
  if (budget && !cost) console.log('  D1 · '+budget.writes+'/'+budget.limits.writes+'   резерв '+budget.reserved+' / '+budget.limits.reserved+' nUSD')
  if (cost) {
    const usd = n=>'$'+(n/1e9).toFixed(9)
    console.log('  Cost · '+cost.reason+'   резерв '+usd(cost.reserve)+'   оцінка '+(cost.estimated===null?'—':usd(cost.estimated))+'   токени '+(cost.tokens??'—'))
    if (cost.db) console.log('  D1 · '+cost.db.day+' UTC   записів '+cost.db.writes+'/30   резерв '+usd(cost.db.reserved)+' / $0.01')
  }
  if (decision) {
    console.log('  v3 · abac/decision  '+JSON.stringify(decision,null,2).replaceAll('\n','\n  '))
    if (decision.allow) {
      const review = decision.obligations.require_review
      console.log('  PEP · '+(review?'REVIEW_REQUIRED → DENY':'попереднє погодження не потрібне')+
        '   ·   output validation '+(output.find(x=>x.stage==="OPA · output/allow")?.status??'SKIP'))
    }
  }
  if (comparison) console.log('\n  v1 · rule only  '+verdict(comparison.v1)+'   →   v2 · ABAC  '+verdict(comparison.v2))
  const result = output.find(x=>x.stage==="OPA · output/allow")
  if (result) console.log('  Output          '+verdict(result.status==='ALLOW')+'   ·   Released: '+(result.status==='ALLOW'?'YES':'NO'))
  console.log()
}

// Presentation view of the same /ai trace. Never print signed claims or payloads.
export function printObligations({id,comparison,decision,steps,cost,output}) {
  const rules = decision.obligations
  const status = name => steps.find(s=>s.stage===name)?.status ?? 'SKIP'
  const outputStatus = output.find(s=>s.stage==='OPA · output/allow')?.status ?? 'SKIP'
  console.log('\n  DECISION TRACE · '+id.slice(0,8)+' · OFFLINE')
  console.log('  v1 · class '+verdict(comparison.v1)+'   v2 · ABAC '+verdict(comparison.v2))
  console.log('  v3 · PDP   allow='+decision.allow+'   require_review='+rules.require_review)
  console.log('  Умови      '+rules.gateway+'   max_tokens='+rules.max_tokens+'   резерв ≤ $'+rules.max_reserve_nusd/1e9)
  console.log('  PEP        '+status('v3 · Policy Obligations')+'   файл '+status('Fixture bytes')+'   бюджет '+status('Budget · simulated'))
  console.log('  Модель     '+(cost?.http===200?'TEST FIXTURE':'SKIP')+'   output/allow '+outputStatus)
}

// Risk routing view: only decisions, execution stages and aggregate usage.
export function printRoutingTrace(trace) {
  console.log('\n  TRACE '+trace.id);
  for(const [i,s] of trace.stages.entries()) {
    if(s.stage==="Data minimization") {
      const m=trace.minimization;
      if(m) {
        console.log('  MINIMIZE · вилучено '+m.removed.join(', ')+' · локальний запис '+m.before.score+'/100');
        console.log('  PUBLIC · '+m.target+' · JWS + SHA-256 '+m.digest.slice(0,12)+'…');
      }
      const d=trace.dynamic;
      if(d) {
        const factors=Object.entries(d.factors).filter(([,v])=>v).map(([k,v])=>k+' +'+v);
        console.log('  v5 · '+d.score+'/100 · '+d.action.toUpperCase()+' · '+(factors.join(', ')||'базовий контекст'));
      }
    }
    console.log('  '+String(i+1).padStart(2,'0')+' '+s.stage.padEnd(25)+s.status);
  }
  if(trace.decision) {
    const d=trace.decision;
    console.log('  Risk: '+d.risk.level.toUpperCase()+' · '+d.risk.factors.join(', '));
    console.log('  CLOUD: '+d.eligibility.cloud.security+' / '+d.eligibility.cloud.outcome);
    console.log('  LOCAL: '+d.eligibility.local.security+' / '+d.eligibility.local.outcome);
    console.log('  Cloud reservation: '+d.cost.estimated_cloud_cost_nusd+' nUSD · '+d.cost.cloud_policy);
    console.log('  v3 shadow: '+(trace.v3?.allow?trace.v3.obligations.route:'DENY / unavailable')+' · v4: '+d.route.toUpperCase());
  }
  if(trace.wire) console.log('  Wire '+trace.wire.version+': '+trace.wire.route.toUpperCase()+' / '+trace.wire.reason+' · '+trace.wire.risk.level);
  if(trace.preview && trace.preview!=='SKIP') console.log('  Cloud metadata preview: '+trace.preview);
  const route=(['DENY','ERROR'].includes(trace.preview)?'deny':trace.decision?.route??'deny').toUpperCase();
  console.log('  Final route: '+route+' · Reason: '+trace.reason);
  console.log('  Calls: cloud simulated='+trace.calls.cloud_simulated+
    ' cloud real='+trace.calls.cloud_real+' local='+trace.calls.local+' · Cloud estimate: '+(trace.cloud_spend_nusd===null?'unknown':trace.cloud_spend_nusd+' nUSD'));
  if(trace.db) console.log('  D1 · '+trace.db.writes+'/30 · reserved '+trace.db.reserved+'/10000000 nUSD');
  if(trace.cloudTokens!=null) console.log('  Cloud usage: '+trace.cloudTokens+' tokens')
  if(trace.usage) console.log('  Local usage: '+trace.usage.prompt_tokens+' input + '+trace.usage.completion_tokens+
    ' output tokens · '+trace.usage.duration_ms+' ms');
}
