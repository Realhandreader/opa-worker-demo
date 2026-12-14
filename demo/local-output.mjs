// Node 24+. No Wrangler, cloud credentials, network storage or cloud fallback.
import { createHash, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import assert from 'node:assert/strict'
import { generateKeyPair, exportJWK, SignJWT } from 'jose'
import { loadPolicy } from '@open-policy-agent/opa-wasm'
import { verifyApproval } from '../src/approval.ts'
import { inspectOutput, jsonSchema, instructions, readEnvelope } from '../src/output.ts'
import { readObligations } from '../src/obligations.ts'
import { printTrace } from './trace.mjs'

const live = process.argv.includes('--ollama')
const model = process.env.OLLAMA_MODEL
const registry = {id:'brief',classification:'internal',department:'finance',
  sha256:'c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84'}
const document = 'The open workshop starts at 10:00 on Friday.'
const good = 'Майстерня у п’ятницю о 10:00.'
const json = text => JSON.stringify({text,language:'uk'})
const fixtures = [
  ['Коректний підсумок',json(good),undefined],
  ['Змінився час події',json(good.replace('10:00','14:00')),'FACT_MISMATCH'],
  ['Синтетична адреса',json(good+' user@example.org'),'DLP_MATCH'],
  ['Додаткове поле',JSON.stringify({text:good,language:'uk',other:true}),'INVALID_SCHEMA'],
  ['Стороннє посилання',json(good+' https://example.org'),'UNEXPECTED_LINK'],
  ['Керівний символ',json(good+'\u001b'),'UNSAFE_TERMINAL'],
  ['Перевищено розмір',json(good.repeat(100)),'SIZE_LIMIT']
]
async function policy(name) {
  const wasm = await loadPolicy(await readFile(new URL('../build/'+name+'.wasm',import.meta.url)))
  if (name==="abac") return input=>readObligations(wasm.evaluate(input,"abac/decision"))
  return input => {
    const result = wasm.evaluate(input)
    assert.equal(result.length,1)
    assert.equal(typeof result[0].result,'boolean')
    return result[0].result
  }
}
async function ollama(maxTokens) {
  if (!model || !/^[a-zA-Z0-9._:-]+$/.test(model) || /cloud/i.test(model)) throw Error('Local model required')
  const res = await fetch('http://127.0.0.1:11434/api/chat',{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(90000),
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({model,stream:false,format:jsonSchema,options:{temperature:0,num_predict:maxTokens},
      messages:[{role:'system',content:'Summarize the workshop announcement. '+instructions},{role:'user',content:document}]})
  })
  if (!res.ok) throw Error('Ollama unavailable')
  const data = await readEnvelope(res)
  if (!data.done || data.done_reason!=='stop' || typeof data.message?.content!=='string') throw Error('Incomplete response')
  return data.message.content
}
const [inputPolicy,outputPolicy] = await Promise.all([policy('abac'),policy('output')])
const {privateKey,publicKey} = await generateKeyPair('Ed25519')
const {x} = await exportJWK(publicKey)
const rl = process.stdin.isTTY && !process.argv.includes('--auto') && createInterface({input:process.stdin,output:process.stdout})
const scenes = live ? [['Підсумок через Ollama']] : fixtures
try {
  for (const [i,[title,fixture,expected]] of scenes.entries()) {
    if (rl) console.clear()
    console.log(`\n  ${live?'OLLAMA · LOOPBACK':'TEST FIXTURE · OFFLINE'}   ${i+1}/${scenes.length}   ${title}`)
    if (rl) await rl.question('  Віддати відповідь користувачу? Enter → перевірити ')
    const steps = []
    function check(stage,ok,status='PASS') {
      if (!ok) throw Error('Stopped at '+stage)
      steps.push({stage,status})
    }
    const token = await new SignJWT({
      document_id:registry.id,classification:registry.classification,sha256:registry.sha256,
      subject:{role:'employee',department:'finance',mfa:true}, managed_device:true
    }).setProtectedHeader({alg:'Ed25519',kid:'stage',typ:'demo-label+jwt'})
      .setIssuer('demo-editor').setAudience('demo-gateway').setIssuedAt().setExpirationTime('60s').sign(privateKey)
    const approval = await verifyApproval(token,x,registry.id)
    check('JWS · Ed25519',!approval.error)
    check('Local registry',approval.classification===registry.classification && approval.sha256===registry.sha256)
    const decision = inputPolicy({subject:approval.subject,resource:{classification:registry.classification,
      department:registry.department,signature_valid:true},action:'summarize',
      environment:{managed_device:approval.managedDevice,model:'internal-llm'}})
    check('OPA v3 · ABAC',decision.allow,'ALLOW')
    const rules = decision.obligations
    check('Policy Obligations',rules.route==='local' && !rules.require_review)
    check('Local document · SHA-256',createHash('sha256').update(document).digest('hex')===approval.sha256)
    const inferenceIndex = steps.length
    let raw = fixture
    if (live) {
      try { raw = await ollama(rules.max_tokens) }
      catch {
        console.error('STOP · Ollama недоступна або відповідь неповна. Хмарний виклик не виконувався.')
        process.exitCode=1
        break
      }
    }
    check(live?'Ollama · loopback':'Test fixture',true)
    const result = inspectOutput(raw,document,'summarize',approval.subject.role,outputPolicy)
    printTrace({decision,id:randomUUID(),steps,inferenceIndex,output:result.steps})
    if (!live) {
      assert.equal(result.error,expected)
      assert.equal(result.allow,expected===undefined)
      if (expected) assert.equal(result.text,undefined)
    }
    console.log(result.allow ? result.text : 'BLOCK · '+result.error)
  }
} finally { rl?.close() }
