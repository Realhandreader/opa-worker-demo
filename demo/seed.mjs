// Explicit one-time setup. Never called by the Worker or dev server.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
const cfg = JSON.parse(readFileSync(new URL("../wrangler.live.jsonc",import.meta.url)));
const db = cfg.d1_databases[0], bucket = cfg.r2_buckets[0].bucket_name;
assert.equal(db.database_name, "opa-stand-labels");
assert.equal(bucket, "opa-stand-docs");
const token = JSON.parse(execFileSync("node_modules/.bin/wrangler",["auth","token","--json"],{encoding:"utf8"})).token;
const base = "https://api.cloudflare.com/client/v4/accounts/"+cfg.account_id;
async function api(path, options={}) {
  const r = await fetch(base+path,{...options,redirect:"error",headers:{...options.headers,Authorization:"Bearer "+token}});
  if (!r.ok) throw Error(path+" HTTP "+r.status+" "+(await r.text()).slice(0,180));
  return r;
}
async function query(sql,params=[]) {
  const response = await api("/d1/database/"+db.database_id+"/query",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sql,params})});
  const {result,success} = await response.json();
  assert(success && result[0].success);
  return result[0].results;
}
const files = [
  ["announcement","public","The open workshop starts at 10:00 on Friday."],
  ["draft","confidential","Internal workshop draft."]
];
const root = "/r2/buckets/"+bucket+"/objects";
const list = async () => (await (await api(root+"?per_page=3")).json()).result.map(o=>o.key);
const existing = await list();
const seed = process.argv.includes("--seed");
if (seed) await query(`CREATE TABLE IF NOT EXISTS labels(
 id TEXT PRIMARY KEY CHECK(id IN ('announcement','draft')),
 classification TEXT NOT NULL CHECK(classification IN ('public','confidential')),
 sha256 TEXT NOT NULL CHECK(length(sha256)=64)
) WITHOUT ROWID`);
const rows = await query("SELECT id, classification, sha256 FROM labels");
for (const [id,classification,text] of files) {
  const key = id+".txt", path = root+"/"+key;
  const sha256 = createHash("sha256").update(text).digest("hex");
  if (seed && !existing.includes(key)) {
    await api(path,{method:"PUT",body:text,headers:{"Content-Type":"text/plain","If-None-Match":"*"}});
    console.log("Created",key);
  }
  assert.equal(await (await api(path)).text(),text);
  const row = rows.find(x=>x.id===id);
  if (seed && !row) {
    await query("INSERT INTO labels VALUES (?,?,?)",[id,classification,sha256]);
    console.log("Inserted",id);
  } else assert.deepEqual(row,{id,classification,sha256});
}
assert.equal((await list()).length,2);
assert.equal((await query("SELECT count(*) AS n FROM labels"))[0].n,2);
console.log("Verified two D1 rows and two R2 objects");
