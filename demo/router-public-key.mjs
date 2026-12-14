// The enrolment output contains only the public Ed25519 x coordinate.
import {generateKeyPairSync,createPublicKey,createPrivateKey} from 'node:crypto'
import {mkdirSync,readFileSync,existsSync,writeFileSync} from 'node:fs'
const path='.wrangler/label-demo/cloud-router.pem'
mkdirSync('.wrangler/label-demo',{recursive:true,mode:0o700})
if(!existsSync(path)) writeFileSync(path,generateKeyPairSync('ed25519').privateKey.export({
  type:'pkcs8',format:'pem'
}),{mode:0o600,flag:'wx'})
const key=createPrivateKey(readFileSync(path))
if(key.asymmetricKeyType!=='ed25519') throw Error('Expected Ed25519')
console.log(createPublicKey(key).export({format:'jwk'}).x)
