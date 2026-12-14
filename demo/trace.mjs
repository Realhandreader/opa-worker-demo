const color = process.stdout.isTTY && !process.env.NO_COLOR
const paint = (n,s) => color ? '\x1b['+n+'m'+s+'\x1b[0m' : s
export const verdict = value => value ? paint(32,'ALLOW') : paint(31,'DENY ')
export function printTrace({id,steps,comparison,output=[],cloudDlp,inferenceIndex=7}) {
  console.log('\n  DECISION TRACE   '+id.slice(0,8))
  for (const [i,{stage,status}] of [...steps,...output].entries()) {
    if (i===0) console.log('  INPUT')
    if (i===inferenceIndex) console.log('  INFERENCE  ·  Cloud DLP '+ (cloudDlp ?? 'N/A'))
    if (i===steps.length) console.log('  OUTPUT')
    const line = '  '+String(i+1).padStart(2,'0')+'   '+stage.padEnd(40)+status
    console.log(paint(({SKIP:90,ALLOW:32,PASS:32,STOP:33,DENY:31,FAIL:31,ERROR:31})[status],line))
  }
  if (comparison) console.log('\n  v1 · rule only  '+verdict(comparison.v1)+'   →   v2 · enforced  '+verdict(comparison.v2))
  const result = output.find(x=>x.stage==="OPA · output/allow")
  if (result) console.log('  Output          '+verdict(result.status==='ALLOW')+'   ·   Released: '+(result.status==='ALLOW'?'YES':'NO'))
  console.log()
}
