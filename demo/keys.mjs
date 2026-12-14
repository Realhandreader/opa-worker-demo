import { generateKeyPairSync } from 'node:crypto'
import { mkdirSync, writeFileSync, readFileSync } from 'node:fs'
const dir = new URL('../.wrangler/label-demo/', import.meta.url)
const path = new URL(process.argv.includes('--mock') ? 'mock.pem' : 'editor.pem', dir)
export function editorKey() { return readFileSync(path, 'utf8') }
if (import.meta.main) {
  mkdirSync(dir, {recursive:true, mode:0o700})
  const {privateKey, publicKey} = generateKeyPairSync('ed25519')
  writeFileSync(path, privateKey.export({format:'pem', type:'pkcs8'}), {mode:0o600})
  console.log(publicKey.export({format:'jwk'}).x)
}
