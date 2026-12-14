// Standalone demonstration only. Keys disappear when the process exits.
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import assert from 'node:assert/strict'
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const digest = text => createHash('sha256').update(text).digest('hex')
const original = 'The open workshop starts at 10:00 on Friday.'
const now = Math.floor(Date.now()/1000)
const header = encode({alg:'EdDSA', typ:'demo-label+jwt', kid:'stage'})
const claims = {iss:'demo-editor', aud:'demo-gateway', exp:now+60,
  document_id:'announcement', classification:'public', sha256:digest(original)}
const input = header+'.'+encode(claims)
const signature = sign(null, Buffer.from(input), privateKey).toString('base64url')
const token = input+'.'+signature
function check(compact, text, time) {
  const [h,p,s] = compact.split('.')
  if (h !== header || !verify(null, Buffer.from(h+'.'+p), publicKey, Buffer.from(s,'base64url'))) return 'STOP · підпис'
  const c = JSON.parse(Buffer.from(p,'base64url').toString())
  if (c.iss !== 'demo-editor' || c.aud !== 'demo-gateway' || c.document_id !== 'announcement') return 'STOP · контекст'
  if (time >= c.exp) return 'STOP · строк дії'
  if (c.sha256 !== digest(text)) return 'STOP · SHA-256'
  return 'OK · передати мітку в OPA'
}
console.log('Локальна симуляція видавця й отримувача. Без мережі.', claims)
for (const [label,jws,text,time,expected] of [
  ['Оригінал',token,original,now,'OK · передати мітку в OPA'],
  ['Інша мітка',header+'.'+encode({...claims,classification:'internal'})+'.'+signature,original,now,'STOP · підпис'],
  ['Інший текст',token,original.replace('10:00','11:00'),now,'STOP · SHA-256'],
  ['Через 60 секунд',token,original,now+60,'STOP · строк дії']
]) {
  const verdict = check(jws,text,time)
  assert.equal(verdict,expected)
  console.log(label.padEnd(20), verdict)
}
