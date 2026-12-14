import { createInterface } from 'node:readline/promises'
const url = 'http://127.0.0.1:8787/'
const cases = [
  ['Анонс', '{"classification":"public"}', 200, true],
  ['Внутрішній звіт', '{"classification":"confidential"}', 200, false],
  ['Без мітки', '{}', 200, false],
  ['Змінимо регістр', '{"classification":"PUBLIC"}', 200, false],
  ['Незавершений JSON', '{"classification":', 400, false],
  ['Інший метод', undefined, 405],
  ['Хто перевірив мітку?', '{"classification":"public","text":"DEMO ONLY — internal draft"}', 200, true]
]
const rl = process.stdin.isTTY && !process.argv.includes('--auto') && createInterface({input:process.stdin,output:process.stdout})
try {
  for (const [i,[title,body,status,allow]] of cases.entries()) {
    if (rl && i) { await rl.question('\nEnter → далі '); console.clear() }
    const method = body ? 'POST' : 'GET'
    console.log(`\n${i+1}/${cases.length}  ${title}\n${method} ${url}\n${body ?? ''}`)
    if (rl) await rl.question('Ваш прогноз?  Enter → виконати ')
    const res = await fetch(url,{method,body,headers:{'Content-Type':'application/json'},redirect:'error',signal:AbortSignal.timeout(5000)})
    const raw = await res.text()
    console.log(`HTTP ${res.status}  ${res.headers.has('Allow')?'Allow: '+res.headers.get('Allow'):''}\n${raw}`)
    if (res.status !== status || (status === 405 ? res.headers.get('Allow') !== 'POST' : JSON.parse(raw).allow !== allow)) throw Error('Неочікувана відповідь')
  }
} finally { rl?.close() }
