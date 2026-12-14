import {createInterface} from 'node:readline/promises'
import {verdict} from './trace.mjs'
const base = process.argv.includes('--cloud')
  ? process.env.COMPARE_URL
  : 'http://127.0.0.1:8787'
if (!base) throw Error('Set COMPARE_URL to your own Worker origin or omit --cloud')
const response = await fetch(base+'/compare',{signal:AbortSignal.timeout(15000)})
if (!response.ok) throw Error('Worker HTTP '+response.status)
const {results} = await response.json()
const names = {
  public:'Публічний анонс · переклад', no_mfa:'Без MFA', unmanaged:'Некерований пристрій',
  guest:'Гість', unsigned:'Немає підтвердженого підпису', wrong_action:'Підсумок замість перекладу',
  wrong_model:'Інша модель', internal:'Внутрішній підсумок · свій відділ',
  other_team:'Інший відділ', internal_cloud:'Внутрішній текст у хмару', confidential:'Конфіденційний документ'
}
const rl = process.stdin.isTTY && !process.argv.includes('--auto') && createInterface({input:process.stdin,output:process.stdout})
try {
  for (const [i,{scenario,input,v1,v2}] of results.entries()) {
    if (rl) {
      console.clear()
      console.log(`\n  ${i+1}/${results.length}  ${names[scenario]}  ·  СИМУЛЯЦІЯ\n`)
      const {subject:s,resource:r,environment:e}=input
      console.log('  Subject      ',s.role,s.department,'· MFA',s.mfa)
      console.log('  Resource     ',r.classification,r.department,'· JWS',r.signature_valid)
      console.log('  Action       ',input.action)
      console.log('  Device       ',e.managed_device?'managed':'unmanaged')
      console.log('  Model        ',e.model)
      await rl.question('\n  Ваш прогноз? Enter → порівняти ')
    }
    console.log('  '+names[scenario].padEnd(37)+' v1 '+verdict(v1)+'   →   v2 '+verdict(v2))
    if (rl && i+1<results.length) await rl.question('\n  Enter → далі ')
  }
} finally { rl?.close() }
