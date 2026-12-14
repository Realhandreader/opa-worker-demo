import {readFile} from 'node:fs/promises'
import {createInterface} from 'node:readline/promises'
import {randomUUID} from 'node:crypto'
import assert from 'node:assert/strict'
import {loadPolicy} from '@open-policy-agent/opa-wasm'
import {authorizeCost,amount,labModel} from '../src/cost.ts'
import {DatabaseSync} from 'node:sqlite'
import {budgetSql,stage} from '../src/cost-db.ts'
import {verdict} from './trace.mjs'

const args = process.argv.slice(2)
if (args.some(a=>!['--auto'].includes(a))) throw Error('Use --auto')

const prompt = 'Translate to Ukrainian: The workshop starts at 10:00 on Friday.'
const bytes = Buffer.byteLength(prompt)
async function load(name) {
  const policy = await loadPolicy(await readFile(new URL('../build/'+name+'.wasm',import.meta.url)))
  return input => {
    const rows = policy.evaluate(input)
    assert.equal(rows.length,1)
    return rows[0].result
  }
}
const [abac,cost] = await Promise.all([load('abac'),load('cost')])
const permitted = abac({
  subject:{role:'employee',mfa:true},resource:{classification:'public',signature_valid:true},
  action:'translate',environment:{model:labModel,managed_device:true}
})
assert.equal(permitted,true)
const db = new DatabaseSync(':memory:')
db.exec(await readFile(new URL('./cost-schema.sql',import.meta.url),'utf8'))
const statement = db.prepare(budgetSql(stage))
const claim = async reserve=>statement.get(reserve)??null
const fresh = () => ({remaining:1_000_000,attempts:0})
const session = fresh()
const scenes = [
  ['Переклад за достатнього бюджету',session,80,'ACCOUNTED'],
  ['Ліміт генерації — 80 токенів',session,81,'TOKEN_LIMIT'],
  ['Менше коштів, ніж потрібно для резерву',{...fresh(),remaining:1000},80,'BUDGET_EXHAUSTED'],
  ['Десять спроб уже використано',{...fresh(),attempts:10},80,'SESSION_QUOTA'],
  ['Шлюз обмежив частоту',session,80,'GATEWAY_RATE_LIMIT','Rate limit exceeded'],
  ['Спільний бюджет шлюзу вичерпано',session,80,'GATEWAY_SPEND_CAP','Spending limit exceeded'],
  ['Четверта спроба запису',session,80,'DB_BUDGET_EXHAUSTED']
]
const rl = process.stdin.isTTY && !args.includes('--auto') && createInterface({input:process.stdin,output:process.stdout})
try {
  for (const [i,[title,state,max_tokens,expected,refusal]] of scenes.entries()) {
    if (rl) console.clear()
    console.log('\n  AI COST LAB    '+'SIMULATION · offline'+'    '+(i+1)+'/'+scenes.length)
    console.log('  '+title+'\n  '+(state===session?'Сесія A':'Окремий приклад')+
      '   '+amount(state.remaining)+'   Спроб '+state.attempts+'/10   max_tokens '+max_tokens)
    if (rl) await rl.question('  Enter → перевірити ')
    const t = await authorizeCost(state,{abac:permitted,input_bytes:bytes,max_tokens},cost,
      async()=>refusal ? {status:429,error:{message:refusal}} :
        {status:200,usage:{prompt_tokens:36,completion_tokens:18}},claim)
    console.log('\n  DECISION TRACE v4    '+randomUUID().slice(0,8))
    console.log('  01  ABAC · тестовий контекст    '+verdict(t.abac))
    console.log('  02  Потрібний резерв             '+amount(t.reserve))
    console.log('  03  OPA · cost/decision          '+verdict(t.decision.allow))
    console.log('  04  SQLite · бюджет D1          '+(t.db?t.db.writes+'/3':t.decision.allow?'DENY':'SKIP'))
    console.log('  05  Gateway                     '+(t.http?'HTTP '+t.http:t.db?'UNKNOWN':'SKIP'))
    console.log('  06  Токени / оцінка за тарифом  '+(t.tokens===null?'—':t.tokens+' / '+amount(t.estimated)))
    console.log('  07  Залишок сесії               '+amount(t.after.remaining))
    console.log('  Результат   '+t.reason)
    assert.equal(t.reason,expected)
    if (rl && i+1<scenes.length) await rl.question('\n  Enter → далі ')
  }
} finally { rl?.close(); db.close() }
