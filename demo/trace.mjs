const color = process.stdout.isTTY && !process.env.NO_COLOR
const paint = (n,s) => color ? '\x1b['+n+'m'+s+'\x1b[0m' : s
export const verdict = value => value ? paint(32,'ALLOW') : paint(31,'DENY ')
export function printTrace({decision,cost,id,steps,comparison,output=[],cloudDlp,inferenceIndex=7}) {
  console.log('\n  DECISION TRACE   '+id.slice(0,8))
  for (const [i,{stage,status}] of [...steps,...output].entries()) {
    if (i===0) console.log('  INPUT')
    if (stage==="OPA · cost/decision") console.log('  COST GOVERNANCE')
    if (i===inferenceIndex) console.log('  INFERENCE  ·  Cloud DLP '+ (cloudDlp ?? 'N/A'))
    if (i===steps.length) console.log('  OUTPUT')
    const line = '  '+String(i+1).padStart(2,'0')+'   '+stage.padEnd(40)+status
    console.log(paint(({SKIP:90,ALLOW:32,PASS:32,STOP:33,DENY:31,FAIL:31,ERROR:31})[status],line))
  }
  if (cost) {
    const usd = n=>'$'+(n/1e9).toFixed(9)
    console.log('  Cost · '+cost.reason+'   резерв '+usd(cost.reserve)+'   оцінка '+(cost.estimated===null?'—':usd(cost.estimated))+'   токени '+(cost.tokens??'—'))
    if (cost.db) console.log('  D1 · '+cost.db.day+' UTC   записів '+cost.db.writes+'/3   резерв '+usd(cost.db.reserved)+' / $0.001')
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
