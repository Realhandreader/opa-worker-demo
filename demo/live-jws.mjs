// Local editor simulation. Only the final scene can invoke the model.
import { printTrace, printObligations } from "./trace.mjs"
import { createHash, createPrivateKey } from 'node:crypto'
import { createInterface } from 'node:readline/promises'
import { SignJWT, base64url } from 'jose'
import { editorKey } from './keys.mjs'
import assert from 'node:assert/strict'

const key = createPrivateKey(editorKey())
const endpoint = new URL('http://127.0.0.1:8787/ai')
if (process.argv.includes('--obligations')) endpoint.port = '8788'
if (process.env.PORT) endpoint.port = process.env.PORT
const docs = {
  announcement: ['public','The open workshop starts at 10:00 on Friday.'],
  draft: ['confidential','Internal workshop draft.']
}
const scenes = [
  ['Без підпису', 'announcement', 'missing', 403, 'JWS required'],
  ['Змінили confidential на public після підписання', 'draft', 'modified', 403, 'Invalid JWS'],
  ['Строк погодження минув', 'announcement', 'expired', 403, 'JWS expired'],
  ['Інша підписана версія — 11:00 замість 10:00', 'announcement', 'changed', 403, 'Registry mismatch'],
  ['Чинний підпис, закрита чернетка', 'draft', 'valid', 403, 'Policy denied'],
  ['Публічний анонс без MFA', 'announcement', 'no-mfa', 403, 'Policy denied'],
  ['Чинний підпис, публічний анонс', 'announcement', 'valid', 200]
]
if (process.argv.includes('--obligations')) {
  if (!process.argv.includes('--mock')) throw Error('Use --mock with --obligations')
  scenes.splice(0,6,['Потрібне окреме погодження', 'announcement','review',403,'REVIEW_REQUIRED'])
}
const interactive = process.stdin.isTTY && !process.argv.includes('--auto')
const rl = interactive && createInterface({input:process.stdin,output:process.stdout})
try {
  for (const [i,[title,id,mode,status,error]] of scenes.entries()) {
    if (rl) console.clear()
    console.log(`\n${i+1}/${scenes.length}  ${title}\nPOST /ai  document_id=${id}`)
    if (rl) await rl.question('Ваш прогноз? Enter → надіслати ')
    const [classification,original] = docs[id]
    const text = mode === 'changed' ? original.replace('10:00','11:00') : original
    const sha256 = createHash('sha256').update(text).digest('hex')
    const now = Math.floor(Date.now()/1000) - (mode==='expired' ? 90 : 0)
    const headers = {'X-Demo-Trace':'1','Content-Type':'application/json'}
    if (mode !== 'missing') {
      const claims = {
        subject:{role:'employee',department:'finance',mfa:mode !== 'no-mfa',...(mode==='review'?{require_review:true}:{})}, managed_device:true,
        document_id:id, classification, sha256, iss:'demo-editor', aud:'demo-gateway', iat:now, exp:now+60}
      let token = await new SignJWT(claims)
        .setProtectedHeader({alg:'Ed25519',typ:'demo-label+jwt',kid:'stage'}).sign(key)
      if (mode === 'modified') {
        const parts = token.split('.')
        parts[1] = base64url.encode(JSON.stringify({...claims,classification:'public'}))
        token = parts.join('.')
      }
      headers['X-Label-JWS'] = token
      console.log('Ed25519 ·',mode === 'modified' ? 'public' : classification,'· SHA-256',sha256.slice(0,12)+'…')
    }
    const res = await fetch(endpoint,{method:'POST',headers,body:JSON.stringify({document_id:id}),
      redirect:'error',signal:AbortSignal.timeout(25000)})
    const data = await res.json()
    if (process.argv.includes('--obligations')) {
      assert.equal(data.trace.comparison.v2,true)
      assert.equal(data.trace.decision.obligations.require_review,mode==='review')
      if (mode==='review') assert(data.trace.steps.slice(5).every(s=>s.status==='SKIP'))
    }
    if (process.argv.includes('--obligations') && !process.argv.includes('--full')) printObligations(data.trace)
    else if (data.trace) printTrace(data.trace)
    console.log('HTTP',res.status,'·',data.error ?? data.response)
    if (status === 200 && res.status === 429 && data.allow === false) {
      console.log('Ліміт спрацював. Без повтору. Для репетиції — npm run demo:cost')
      break
    }
    assert.equal(res.status,status)
    assert.equal(data.allow,status === 200)
    assert.equal(data.error,error)
    if (status === 200) assert.equal(data.mode,process.argv.includes('--mock') ? 'mock' : 'cloudflare')
  }
} finally { rl?.close() }
