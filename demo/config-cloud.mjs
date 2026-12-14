// Generates an ignored deployment config and a separate local signing key.
// Never copy tokens, the private key or the dev environment to the Worker.
import {generateKeyPairSync,createPrivateKey,createPublicKey} from 'node:crypto'
import {readFileSync,writeFileSync,mkdirSync,existsSync} from 'node:fs'
const source=JSON.parse(readFileSync('wrangler.live.jsonc'))
const {account_id,d1_databases,r2_buckets}=source
if (!/^[a-f0-9]{32}$/.test(account_id) || d1_databases[0]?.binding!=='LABELS' ||
    r2_buckets[0]?.binding!=='DOCS' || source.vars.GATEWAY_ID!=='demo-budget-gateway') throw Error('Check lab config')
mkdirSync('.wrangler/label-demo',{recursive:true,mode:0o700})
const path='.wrangler/label-demo/cloud-router.pem'
if (!existsSync(path)) writeFileSync(path,generateKeyPairSync('ed25519').privateKey.export({format:'pem',type:'pkcs8'}),{flag:'wx',mode:0o600})
const key=createPublicKey(createPrivateKey(readFileSync(path))).export({format:'jwk'})
const peerPath='.wrangler/label-demo/pop-public-x'
const peer=existsSync(peerPath)?readFileSync(peerPath,'utf8').trim():undefined
if(peer!==undefined && (!/^[a-zA-Z0-9_-]{43}$/.test(peer) ||
  Buffer.from(peer,'base64url').toString('base64url')!==peer || peer===key.x)) throw Error('Invalid peer key')
const config={
  name:'demo-risk-router',main:'../src/cloud-worker.ts',compatibility_date:'2026-12-06',
  account_id,workers_dev:true,preview_urls:false,observability:{enabled:false},
  vars:{MODE:'edge',LABEL_PUBLIC_X:key.x,POP_PUBLIC_X:peer,GATEWAY_ID:source.vars.GATEWAY_ID},
  ai:{binding:'AI'},
  d1_databases:[{binding:'LABELS',database_name:d1_databases[0].database_name,database_id:d1_databases[0].database_id}],
  r2_buckets:[{binding:'DOCS',bucket_name:r2_buckets[0].bucket_name}]
}
writeFileSync('.wrangler/risk.json',JSON.stringify(config,null,2),{mode:0o600})
