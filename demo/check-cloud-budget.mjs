import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import {claimSql} from '../src/cost-db.ts'
const db=new DatabaseSync(':memory:')
db.exec("CREATE TABLE cost_lab_budget(id INTEGER PRIMARY KEY,day TEXT,writes INTEGER CHECK(writes<=3),reserved INTEGER CHECK(reserved<=1000000)); INSERT INTO cost_lab_budget VALUES(1,date('now'),3,875619)")
db.exec(readFileSync(new URL('./cost-migrate-test.sql',import.meta.url),'utf8'))
const claim=n=>db.prepare(claimSql).get(n)
for (let n=4;n<=30;n++) {
  const r=claim(291873)
  assert.equal(r.writes,n)
  assert.equal(r.reserved,n*291873)
}
assert.equal(claim(1),undefined)
db.exec("UPDATE cost_lab_budget SET day='2000-01-01'")
assert.equal(claim(9900000).writes,1)
assert.equal(claim(100001),undefined)
assert.equal(claim(100000).reserved,10000000)
assert.equal(claim(1),undefined)
assert.equal(db.prepare("SELECT count(*) AS n FROM cost_lab_budget").get().n,1)
db.close()
console.log('PASS · migration, 30 writes, 10M nUSD, UTC rollover')
