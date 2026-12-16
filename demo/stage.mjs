// Presenter view. No network, inference, persistent keys or deployment configuration.
import {readFileSync} from 'node:fs'
import {createInterface} from 'node:readline/promises'
import assert from 'node:assert/strict'

const read = name => readFileSync(new URL(name, import.meta.url))
const args = process.argv.slice(2)
const start = args.find(a => a !== '--auto') ?? '02'
const archive = /^[ABCD]$/.test(start)
const cards = archive ? [...'ABCD'] : ['02','08','11','15','17','20']
if (!cards.includes(start) || args.some(a => a !== '--auto' && a !== start))
  throw Error('node demo/stage.mjs [02|08|11|15|17|20|A|B|C|D] [--auto]')
const rl = process.stdin.isTTY && !args.includes('--auto')
  ? createInterface({input:process.stdin,output:process.stdout}) : null

async function policy(name) {
  const {loadPolicy} = await import('@open-policy-agent/opa-wasm')
  const wasm = await loadPolicy(read('../build/'+name+'.wasm'))
  return input => {
    const rows = wasm.evaluate(input)
    assert.equal(rows.length,1)
    assert.equal(typeof rows[0].result,'boolean')
    return rows[0].result ? 'ALLOW' : 'DENY'
  }
}
function excerpt(file, marker, pattern, count) {
  const block = read(file).toString().split(/\r?\n(?= *(?:TEST FIXTURE · OFFLINE +)?\d+\/\d+ +)/)
    .find(part => part.trimStart().startsWith(marker))
  assert.ok(block,marker)
  const lines = block.split(/\r?\n/).filter(l => pattern.test(l))
  assert.equal(lines.length,count)
  console.log(lines.join('\n'))
}
async function render(id) {
  if (archive) {
    const row = read('run-abcd.md').toString().split('\n').find(l=>l.startsWith('| '+id+' |') && !l.includes('Trace'))
    assert.ok(row)
    const [,scene,route,risk,preview,time,tokens,release] = row.split('|').map(v=>v.trim())
    assert.ok(release)
    console.log('ЗАПИС · Pop!_OS · A–D · до виправлення D\n')
    console.log(scene+'   '+route+'   ·   '+risk+'   ·   Preview '+preview)
    console.log('    '+time+'   ·   '+tokens+' токенів\n    Видача · '+release)
    if (id==='D') console.log('    У старому trace LOW, у контракті moderate.')
    return
  }
  if (id==='02') {
    console.log('02   ЛОКАЛЬНО · security/allow · Wasm\n')
    const legacy = await policy('legacy')
    for (const classification of ['confidential','public','PUBLIC',undefined]) {
      const input = {text:'internal draft',classification}
      console.log(JSON.stringify(input).padEnd(60),legacy(input))
    }
  } else if (id==='08') {
    console.log('08   ЛОКАЛЬНО · Wasm · синтетичні атрибути\n')
    const v1 = await policy('legacy'), v2 = await policy('abac')
    const cloud = '@cf/meta/llama-3.3-70b-instruct-fp8-fast'
    for (const [label,classification,mfa,model] of [
      ['Анонс · переклад','public',true,cloud],['Той самий без MFA','public',false,cloud],
      ['Свій відділ · підсумок','internal',true,'internal-llm'],['Той самий у хмару','internal',true,cloud]]) {
      const input = {subject:{role:'employee',department:'finance',mfa},
        resource:{classification,department:'finance',signature_valid:true},
        action:classification==='public'?'translate':'summarize',environment:{model,managed_device:true}}
      console.log(label.padEnd(28),'v1',v1({classification}).padEnd(6),'→  v2',v2(input))
    }
  } else if (id==='11') {
    console.log('11   ЛОКАЛЬНО · Ed25519 · одноразова пара ключів\n')
    await import('./jws.mjs')
  } else if (id==='15') {
    console.log('15   ЗАПИС · POST /ai · публічний анонс без MFA\n')
    excerpt('abac-replay.txt','6/7',/JWS ·|D1 ·|OPA v2|R2 ·|AI Gateway|v1 ·|HTTP 403/,7)
  } else if (id==='17') {
    console.log('17   ЗАПИС · тестовий Worker · потрібне погодження\n')
    excerpt('obligations-replay.txt','1/2',/OPA v2|v3 · Policy|Fixture bytes|Budget ·|require_review|PEP ·/,6)
  } else {
    console.log('20   ЗАПИС · тестова відповідь · змінений час\n')
    excerpt('output-replay.txt','TEST FIXTURE · OFFLINE   2/7',/ABAC|Local DLP|Time \/|output\/allow|Release to|BLOCK ·/,6)
  }
}
try {
  for (const id of cards.slice(cards.indexOf(start))) {
    if (rl) {
      if ((await rl.question('Показати '+id+' · Enter    Вийти · q  ')).trim()==='q') break
      console.clear()
    }
    await render(id)
    console.log()
  }
} finally { rl?.close() }
