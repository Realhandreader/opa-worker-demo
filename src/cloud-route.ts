import {loadPolicy} from "@open-policy-agent/opa-wasm";
import wasm from "../build/cloud_route.wasm";
import {z} from "zod";
import {readObligations} from "./obligations";
import {cloudModel} from "./decisions";

const entry = z.strictObject({
  version:z.literal("routing.v1"), allow:z.boolean(), route:z.enum(["cloud","local","deny"]),
  reason:z.enum(["CLOUD_APPROVED","LOCAL_ONLY","CLOUD_UNAVAILABLE","CLOUD_BUDGET_EXHAUSTED",
    "NO_AVAILABLE_ROUTE","POLICY_DENIED","REVIEW_REQUIRED","OUTPUT_UNAVAILABLE","INVALID_STATE"]),
  risk:z.strictObject({level:z.enum(["low","moderate","high"])}),
  eligible:z.strictObject({cloud:z.boolean(),local:z.boolean()}), obligations:z.unknown()
});
export async function router() {
  const policy = await loadPolicy(wasm);
  return (input:unknown)=>{
    const [{result:d}] = z.tuple([z.strictObject({result:entry})]).parse(policy.evaluate(input));
    const checked = readObligations([{result:{allow:d.allow,obligations:d.obligations}}]);
    if (checked.allow ? (d.route !== checked.obligations.route || !d.eligible[checked.obligations.route] ||
        checked.obligations.require_review) : d.route !== "deny") throw Error("Invalid routing decision");
    return {...d,...checked};
  };
}
export type RouteDecision = ReturnType<Awaited<ReturnType<typeof router>>>;

export function examples() {
  const subject = {role:"employee",department:"finance",mfa:true};
  const resource = {classification:"public",signature_valid:true};
  const environment = {managed_device:true,model:cloudModel,local_model:"internal-llm"};
  const state = {cloud_available:true,local_available:true,budget_available:true,output_ready:true};
  const a = {subject,resource,environment,state,action:"translate"};
  const b = {...a,resource:{...resource,classification:"internal",department:"finance"},
    environment:{...environment,model:"internal-llm"},action:"summarize"};
  return {
    public:a,
    budget:{...a,state:{...state,budget_available:false}},
    offline:{...a,state:{...state,cloud_available:false}},
    exhausted:{...a,state:{...state,budget_available:false,local_available:false}},
    internal:b,
    local_down:{...b,state:{...state,local_available:false}},
    wrong_team:{...b,subject:{...subject,department:"engineering"}},
    confidential:{...a,resource:{...resource,classification:"confidential"}},
    restricted:{...a,resource:{...resource,classification:"restricted"}},
    invalid_signature:{...a,resource:{...resource,signature_valid:false}},
    no_mfa:{...a,subject:{...subject,mfa:false}},
    unmanaged:{...a,environment:{...environment,managed_device:false}},
    unknown:{...a,resource:{...resource,classification:"unknown"}},
    review:{...a,subject:{...subject,require_review:true}},
    output_down:{...a,state:{...state,output_ready:false}}
  };
}
