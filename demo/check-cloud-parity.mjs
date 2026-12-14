import {readFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import assert from 'node:assert/strict'
import {loadPolicy} from '@open-policy-agent/opa-wasm'
const wasm=await loadPolicy(readFileSync('build/cloud_route.wasm'))
const {simulation,inference_calls,results}=JSON.parse(readFileSync(process.argv[2]??'demo/cloud-contract.json','utf8'))
assert(simulation && inference_calls===0 && results.length===15)
for(const {input,decision,scenario} of results){
  const native=JSON.parse(execFileSync(process.env.OPA??'opa',[
    'eval','-f','json','-d','policies/abac.rego','-d','policies/cloud_route.rego','-I','data.cloud_route.decision'
  ],{input:JSON.stringify(input),encoding:'utf8'}))
  assert.deepEqual(native.result[0].expressions[0].value,decision,scenario)
  assert.deepEqual(wasm.evaluate(input),[{result:decision}],scenario)
}
console.log('15/15 · native Rego = bundled Wasm = Cloudflare fixtures')
