import {readFileSync} from 'node:fs'
import {createPrivateKey,createHash} from 'node:crypto'
import assert from 'node:assert/strict'
import {SignJWT} from 'jose'
import {printTrace} from './trace.mjs'
import {routerOrigin} from './router-origin.mjs'
const base=routerOrigin()
const args=process.argv.slice(2)
if(args.length>1 || args.some(a=>!['--preview','--execute'].includes(a))) throw Error('Use --preview or --execute')
const execute=args.includes('--execute')
const options={redirect:'error',signal:AbortSignal.timeout(25000)}
if(!args.length){
  const res=await fetch(base+'/v1/routing',options)
  if(!res.ok) throw Error('Matrix HTTP '+res.status)
  const {simulation,inference_calls,results}=await res.json()
  assert.equal(simulation,true)
  assert.equal(inference_calls,0)
  assert.deepEqual(results.map(r=>r.decision.route),['cloud','local','local','deny','local',...Array(10).fill('deny')])
  console.log('CLOUDFLARE · WASM · SIMULATION · 0 INFERENCE CALLS')
  for(const {scenario,decision:d} of results)
    console.log(scenario.padEnd(20),d.risk.level.padEnd(9),d.route.toUpperCase().padEnd(7),d.reason)
} else {
  const key=createPrivateKey(readFileSync('.wrangler/label-demo/cloud-router.pem'))
  const document_id='announcement'
  const sha256=createHash('sha256').update('The open workshop starts at 10:00 on Friday.').digest('hex')
  const token=await new SignJWT({document_id,classification:'public',sha256,
    subject:{role:'employee',department:'finance',mfa:true},managed_device:true})
    .setProtectedHeader({alg:'Ed25519',kid:'stage',typ:'demo-label+jwt'})
    .setIssuer('demo-editor').setAudience(execute?'risk-execute':'risk-preview')
    .setIssuedAt().setExpirationTime('45s').sign(key)
  const res=await fetch(base+(execute?'/ai':'/v1/route'),{...options,method:'POST',
    headers:{'Content-Type':'application/json','X-Label-JWS':token,'X-Demo-Trace':'1'},body:JSON.stringify({document_id})})
  const data=await res.json().catch(()=>null)
  if(data?.trace) printTrace(data.trace)
  console.log('HTTP',res.status,data?.error??(execute?data?.response:data?.decision?.route))
  assert.equal(res.status,200)
  if(!execute) {
    assert.equal(data.preview,true)
    assert.equal(data.inference_calls,0)
    console.log('PREVIEW ·',data.decision.reason,'· reserve',data.reserve_nusd,'nUSD · 0 inference calls')
  } else assert.equal(data.allow,true)
}
