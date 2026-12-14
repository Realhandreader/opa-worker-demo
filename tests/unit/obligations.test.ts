import {it,expect} from "vitest";
import {readObligations} from "../../src/obligations";

const rules = {route:"cloud",model:"@cf/meta/llama-3.3-70b-instruct-fp8-fast",
  gateway:"demo-budget-gateway",max_tokens:80,max_reserve_nusd:300000,require_review:false,
  validate_output:true,collect_log:false,skip_cache:true};
it.each([{unknown:true},{max_tokens:81},{max_tokens:0},{max_reserve_nusd:300001},
  {gateway:"other"},{skip_cache:false},{validate_output:false},{collect_log:true},
  {require_review:undefined},{route:"local"}])("rejects unsupported obligations %j",changes=>{
  expect(()=>readObligations([{result:{allow:true,obligations:{...rules,...changes}}}])).toThrow();
});
it("rejects boolean, absent and ambiguous v3 results",()=>{
  for (const rows of [[{result:true}],[],[{result:false},{result:true}]])
    expect(()=>readObligations(rows)).toThrow();
});
