import { z } from "zod";

// Executor capabilities are an independent ceiling. Reject unknown requirements,
// extra keys, wrong types and attempts to make mandatory controls optional.
const common = {validate_output:z.literal(true),require_review:z.boolean()};
const cloud = z.strictObject({
  ...common,route:z.literal("cloud"),model:z.literal("@cf/meta/llama-3.3-70b-instruct-fp8-fast"),
  gateway:z.literal("demo-budget-gateway"),max_tokens:z.int().min(1).max(80),
  max_reserve_nusd:z.int().min(1).max(300000),
  collect_log:z.literal(false),skip_cache:z.literal(true)
});
const local = z.strictObject({
  ...common,route:z.literal("local"),model:z.literal("internal-llm"),max_tokens:z.int().min(1).max(150)
});
const decision = z.discriminatedUnion("allow",[
  z.strictObject({allow:z.literal(false),obligations:z.strictObject({})}),
  z.strictObject({allow:z.literal(true),obligations:z.discriminatedUnion("route",[cloud,local])})
]);
export type Decision = z.infer<typeof decision>;
export function readObligations(rows:unknown):Decision {
  return z.tuple([z.strictObject({result:decision})]).parse(rows)[0].result;
}
