import {createPrivateKey} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {SignJWT} from 'jose'
import {z} from 'zod'
import {readEnvelope} from '../src/output.ts'
import {parseRoutingV1} from '../src/routing.ts'

import {routerOrigin} from './router-origin.mjs'
const sha256='c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84'
const document_id='announcement'
const count=z.int().min(0)
const state=z.strictObject({cloud_available:z.literal(true),local_available:z.literal(false),
  output_ready:z.literal(true),budget_available:z.boolean()})

// Dedicated issuer for one fixed synthetic public fixture. Never forward the
// coordinator's original JWS, claims, input text or locally chosen runtime state.
export function createEdge({previewOnly=true,key,send=fetch,origin}={}) {
  const base=routerOrigin(origin)
  let approved
  async function post(ref,execute) {
    if(ref.sha256!==sha256 || ref.document_id!==document_id || !z.uuidv4().safeParse(ref.id).success)
      throw Error('Unrecognized public fixture')
    const signingKey=key??createPrivateKey(readFileSync('.wrangler/label-demo/cloud-router.pem'))
    const token=await new SignJWT({document_id,classification:'public',sha256,trace_id:ref.id,
      subject:{role:'employee',department:'finance',mfa:true},managed_device:true})
      .setProtectedHeader({alg:'Ed25519',kid:'stage',typ:'demo-label+jwt'})
      .setIssuer('demo-editor').setAudience(execute?'risk-execute':'risk-preview')
      .setIssuedAt().setExpirationTime('45s').sign(signingKey)
    const res=await send(base+(execute?'/ai':'/v1/route'),{
      method:'POST',redirect:'error',signal:AbortSignal.timeout(execute?25000:10000),
      headers:{'Content-Type':'application/json','X-Label-JWS':token,'X-Demo-Trace':'1'},
      body:JSON.stringify({document_id})})
    if(res.status!==200) throw Error('Worker refused request')
    const body=await readEnvelope(res)
    if(body.trace?.id!==ref.id) throw Error('Trace mismatch')
    return body
  }
  return {
    previewOnly,
    async preview(ref) {
      approved=undefined
      const body=await post(ref,false)
      const route=parseRoutingV1(body.decision)
      const availability=state.parse(body.trace.routeState)
      if(body.preview!==true || body.inference_calls!==0 || body.trace_id!==ref.id ||
          body.reserve_nusd!==ref.estimate || body.trace.cost ||
          JSON.stringify(parseRoutingV1(body.trace.routing))!==JSON.stringify(route))
        throw Error('Preview mismatch')
      if(route.route==='cloud' && availability.budget_available &&
          JSON.stringify(route.obligations)===JSON.stringify(ref.obligations)) approved={ref,route}
      else if(route.route==='cloud') throw Error('Invalid approval')
      return {decision:route,budgetBlocked:!availability.budget_available}
    },
    async execute(ref) {
      if(previewOnly || approved?.ref!==ref) throw Error('Preview required')
      const {route}=approved
      approved=undefined
      const body=await post(ref,true)
      const {routing,cost,output}=body.trace
      if(body.allow!==true || body.mode!=='cloudflare' || typeof body.response!=='string' ||
          JSON.stringify(parseRoutingV1(routing))!==JSON.stringify(route) ||
          cost?.reserve!==ref.estimate || cost.http!==200 || !cost.db || cost.decision?.allow!==true ||
          !output?.some(s=>s.stage==='OPA · output/allow' && s.status==='ALLOW') ||
          output.at(-1)?.stage!=='Release to terminal' || output.at(-1)?.status!=='PASS')
        throw Error('Execution mismatch')
      return {raw:JSON.stringify({text:body.response,language:'uk'}),
        writes:count.max(30).parse(cost.db.writes),reserved:count.max(10000000).parse(cost.db.reserved),
        estimated:count.nullable().parse(cost.estimated),tokens:count.nullable().parse(cost.tokens)}
    }
  }
}
