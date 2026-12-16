import { z } from "zod";

export const cloudId = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
export const localId = "internal-llm";
const uint = z.int().min(0).max(1_000_000_000);
const modelId = z.enum([cloudId,localId]);
const operation = z.enum(["translate","summarize"]);
const label = z.string().regex(/^[a-z_]{1,24}$/);
export const routingSubject = z.strictObject({
  role:z.string().regex(/^[a-z_]{1,24}$/), department:z.string().regex(/^[a-z_]{1,24}$/),
  mfa:z.boolean(), require_review:z.boolean().default(false),
});
export const routingInput = z.strictObject({
  subject:routingSubject, resource:z.strictObject({
    classification:label, department:z.string().regex(/^[a-z_]{1,24}$/),signature_valid:z.boolean()
  }),
  operation, managed_device:z.boolean(), allowed_models:z.array(modelId).max(2),
  available:z.strictObject({local:z.boolean(),cloud:z.boolean()}),
  capabilities:z.strictObject({
    output_validation:z.boolean(),cloud_no_log:z.boolean(),cloud_no_cache:z.boolean(),
    cloud_structured:z.boolean(),local_structured:z.boolean(),
    local_max_tokens:z.int().min(0).max(150),cloud_max_tokens:z.int().min(0).max(80),
  }),
  input_bytes:z.int().min(1).max(4096),
  cost:z.strictObject({remaining:uint,estimate:uint.min(1),attempts:uint}),
});
const eligibility = z.strictObject({
  security:z.enum(["ABAC_DENIED","MODEL_NOT_ALLOWED","REVIEW_REQUIRED","OBLIGATIONS_UNAVAILABLE","ELIGIBLE"]),
  outcome:z.enum(["ABAC_DENIED","MODEL_NOT_ALLOWED","REVIEW_REQUIRED","OBLIGATIONS_UNAVAILABLE","READY",
    "LOCAL_UNAVAILABLE","CLOUD_UNAVAILABLE","CLOUD_BUDGET_EXHAUSTED","CLOUD_COST_POLICY_DENIED"]),
});
const reasons = z.enum(["INVALID_JWS","UNKNOWN_CLASSIFICATION","CLASSIFICATION_DENIED","MFA_REQUIRED",
  "MANAGED_DEVICE_REQUIRED","SUBJECT_NOT_AUTHORIZED","REVIEW_REQUIRED","OBLIGATIONS_UNAVAILABLE",
  "LOCAL_UNAVAILABLE","NO_AUTHORIZED_AVAILABLE_ROUTE","CLOUD_READY","LOCAL_AUTHORIZED",
  "ABAC_DENIED","MODEL_NOT_ALLOWED","CLOUD_UNAVAILABLE","CLOUD_BUDGET_EXHAUSTED","CLOUD_COST_POLICY_DENIED"]);
const commonObligations = {validate_output:z.literal(true),require_review:z.literal(false)};
const cloudRules = z.strictObject({...commonObligations,route:z.literal("cloud"),model:z.literal(cloudId),
  gateway:z.literal("demo-budget-gateway"),max_tokens:z.int().min(1).max(80),max_reserve_nusd:uint.min(1).max(300000),
  collect_log:z.literal(false),skip_cache:z.literal(true)});
const localRules = z.strictObject({...commonObligations,route:z.literal("local"),model:z.literal(localId),
  max_tokens:z.int().min(1).max(150)});
const common = {
  reason:reasons,
  risk:z.union([
    z.strictObject({level:z.literal("low"),factors:z.tuple([z.literal("VERIFIED_LABEL"),z.literal("MANAGED_DEVICE"),z.literal("MFA_VERIFIED"),z.literal("ABAC_AUTHORIZED")])}),
    z.strictObject({level:z.literal("moderate"),factors:z.tuple([z.literal("LOCAL_ONLY_AUTHORIZATION")])}),
    z.strictObject({level:z.literal("high"),factors:z.tuple([z.literal("SECURITY_CONTEXT_NOT_AUTHORIZED")])}),
  ]),
  eligibility:z.strictObject({cloud:eligibility,local:eligibility}),
  cost:z.strictObject({cloud_budget_available:z.boolean(),estimated_cloud_cost_nusd:uint.min(1),
    cloud_policy:z.enum(["NOT_ELIGIBLE","INVALID_CONTEXT","INPUT_LIMIT","TOKEN_LIMIT","RESERVE_LIMIT","SESSION_QUOTA","BUDGET_EXHAUSTED","WITHIN_BUDGET"])}),
};
const schema = z.discriminatedUnion("route",[
  z.strictObject({...common,allow:z.literal(false),route:z.literal("deny"),model:z.null(),obligations:z.strictObject({})}),
  z.strictObject({...common,allow:z.literal(true),route:z.literal("local"),model:z.literal(localId),obligations:localRules}),
  z.strictObject({...common,allow:z.literal(true),route:z.literal("cloud"),model:z.literal(cloudId),obligations:cloudRules}),
]);
export type RoutingInput = z.input<typeof routingInput>;
export type RoutingDecision = z.infer<typeof schema>;

export function decideRouting(raw:unknown,evaluate:(input:unknown)=>unknown):RoutingDecision {
  const input=routingInput.parse(raw);
  const decision=z.tuple([z.strictObject({result:schema})]).parse(evaluate(input))[0].result;
  // Cheap independent invariants at the PEP, even if an incorrect bundle is loaded.
  if (decision.cost.estimated_cloud_cost_nusd !== input.cost.estimate ||
      decision.cost.cloud_budget_available !== (decision.cost.cloud_policy === "WITHIN_BUDGET")) {
    throw Error("Cost decision mismatch");
  }
  toRoutingV1(decision,input); // Validate risk against eligible routes, including denied requests.
  if (decision.allow) {
    const slot=decision.eligibility[decision.route];
    if (slot.security !== "ELIGIBLE" || slot.outcome !== "READY" ||
        !input.available[decision.route] || !input.allowed_models.includes(decision.model) ||
        !input.resource.signature_valid || input.subject.role !== "employee" || !input.subject.mfa ||
        !input.managed_device || input.subject.require_review || !input.capabilities.output_validation ||
        !["finance","engineering"].includes(input.subject.department)) throw Error("Unauthorized decision");
    if (decision.route === "cloud" && (input.resource.classification !== "public" || input.operation !== "translate" ||
        !decision.cost.cloud_budget_available || input.cost.estimate > input.cost.remaining ||
        input.cost.estimate > decision.obligations.max_reserve_nusd || input.cost.attempts >= 30 ||
        !input.capabilities.cloud_no_log || !input.capabilities.cloud_no_cache || !input.capabilities.cloud_structured ||
        decision.obligations.max_tokens > input.capabilities.cloud_max_tokens)) throw Error("Cloud ceiling");
    if (decision.route === "local" && (!(input.resource.classification === "public" && input.operation === "translate" ||
        input.resource.classification === "internal" && input.operation === "summarize" &&
        input.subject.department === input.resource.department) || !input.capabilities.local_structured ||
        decision.obligations.max_tokens > input.capabilities.local_max_tokens)) throw Error("Local ceiling");
  }
  return decision;
}

// Shared wire format from the deployed-cloud snapshot. The richer local
// decision remains available in trace; it is never sent as a wire payload.
const wireReasons=z.enum(["CLOUD_APPROVED","LOCAL_ONLY","CLOUD_UNAVAILABLE","CLOUD_BUDGET_EXHAUSTED",
  "NO_AVAILABLE_ROUTE","POLICY_DENIED","REVIEW_REQUIRED","OUTPUT_UNAVAILABLE","INVALID_STATE"]);
const wireBase={
  version:z.literal("routing.v1"),reason:wireReasons,
  risk:z.strictObject({level:z.enum(["low","moderate","high"])}),
  eligible:z.strictObject({cloud:z.boolean(),local:z.boolean()})
};
const wireSchema=z.discriminatedUnion("route",[
  z.strictObject({...wireBase,allow:z.literal(true),route:z.literal("cloud"),obligations:cloudRules}),
  z.strictObject({...wireBase,allow:z.literal(true),route:z.literal("local"),obligations:localRules}),
  z.strictObject({...wireBase,allow:z.literal(false),route:z.literal("deny"),obligations:z.strictObject({})}),
]);
export type RoutingV1=z.infer<typeof wireSchema>;
export function parseRoutingV1(raw:unknown):RoutingV1 {
  const wire=wireSchema.parse(raw);
  const level=wire.eligible.cloud?"low":wire.eligible.local?"moderate":"high";
  if (wire.risk.level!==level || (wire.allow&&!wire.eligible[wire.route])) throw Error("Invalid routing.v1 eligibility");
  const reasonOk = wire.route==="cloud" ? wire.reason==="CLOUD_APPROVED" :
    wire.route==="local" ? ["LOCAL_ONLY","CLOUD_UNAVAILABLE","CLOUD_BUDGET_EXHAUSTED"].includes(wire.reason) :
    ["NO_AVAILABLE_ROUTE","POLICY_DENIED","REVIEW_REQUIRED","OUTPUT_UNAVAILABLE","INVALID_STATE"].includes(wire.reason);
  if (!reasonOk) throw Error("Invalid routing.v1 reason");
  return wire;
}

export function toRoutingV1(d:RoutingDecision,input:RoutingInput):RoutingV1 {
  // OUTPUT_UNAVAILABLE is an executor state, not a revocation of model eligibility.
  const eligible=(status:typeof d.eligibility.cloud.security) =>
    status==="ELIGIBLE" || status==="OBLIGATIONS_UNAVAILABLE";
  const e={cloud:eligible(d.eligibility.cloud.security),local:eligible(d.eligibility.local.security)};
  let reason:RoutingV1["reason"];
  if (d.route==="cloud") reason="CLOUD_APPROVED";
  else if (d.route==="local") reason=!e.cloud?"LOCAL_ONLY":
    !input.available.cloud || d.eligibility.cloud.security==="OBLIGATIONS_UNAVAILABLE"?"CLOUD_UNAVAILABLE":
    !d.cost.cloud_budget_available?"CLOUD_BUDGET_EXHAUSTED":"LOCAL_ONLY";
  else if (d.reason==="REVIEW_REQUIRED") reason="REVIEW_REQUIRED";
  else if (!e.cloud&&!e.local) reason="POLICY_DENIED";
  else if (!input.capabilities.output_validation) reason="OUTPUT_UNAVAILABLE";
  else reason="NO_AVAILABLE_ROUTE";
  return parseRoutingV1({
    version:"routing.v1",allow:d.allow,route:d.route,reason,
    risk:{level:d.risk.level},eligible:e,obligations:d.obligations,
  });
}

const requestSchema=z.strictObject({
  document_id:z.string().regex(/^[a-z0-9-]{1,64}$/),
  operation,
});
export type DocumentRecord = {classification:string;department:string;sha256:string;text:string};
export type Approval = {classification:string;sha256:string;subject:unknown;managedDevice:unknown};
type Usage = {prompt_tokens:number;completion_tokens:number;duration_ms:number};
type Inference = {raw:string;usage?:Usage;simulated?:boolean};
type Output = {allow:boolean;text?:string;error?:string;steps?:unknown[]};
type Simulation = NonNullable<Extract<RoutingDecision,{route:"cloud"}>["obligations"]>;
type Local = Extract<RoutingDecision,{route:"local"}>["obligations"];
type Operational = Pick<RoutingInput,"allowed_models"|"available"|"capabilities"|"cost">;
type CloudRef = Readonly<{id:string;document_id:string;sha256:string;estimate:number;obligations:Simulation}>;
type Runtime = {
  signals():unknown;
  policy(input:unknown,entry:"risk/decision"|"minimize/allow"):unknown;
  projectionProof?():Promise<string>;
  verify(token:string|null,id:string):Promise<Approval|null>;
  lookup(id:string):DocumentRecord|undefined;
  digest(text:string):string;
  evaluate(input:unknown):unknown;
  v3(input:unknown):unknown;
  edge?: {
    previewOnly:boolean;
    preview(ref:CloudRef):Promise<{decision:unknown;budgetBlocked:boolean}>;
    execute(ref:CloudRef):Promise<{raw:string;estimated:number|null;tokens:number|null;writes:number;reserved:number}>;
  };
  // Optional metadata-only preview. No client token or document bytes cross this boundary.
  cloudPreview?:(reference:Readonly<{document_id:string}>)=>Promise<unknown>;
  cloudSimulation(obligations:Simulation):Promise<Inference>; // Intentionally cannot receive a document.
  localInference(text:string,op:z.infer<typeof operation>,obligations:Local):Promise<Inference>;
  validate(raw:unknown,text:string,op:z.infer<typeof operation>,role:string):Output;
};
const signalsSchema=z.strictObject({
  new_location:z.boolean(),unfamiliar_device:z.boolean(),exposure_alert:z.boolean(),
  mfa_age_minutes:uint,requests_60s:uint,
});
const scoreSchema=z.strictObject({
  score:z.int().min(0).max(100),action:z.enum(["pass","local_only","review","deny"]),
  factors:z.strictObject({internal:uint,pii:uint,new_location:uint,unfamiliar_device:uint,
    stale_mfa:uint,burst:uint,exposure_alert:uint}),
});
type Score=z.infer<typeof scoreSchema>;
type Projection={before:Score;removed:string[];target:string;digest:string};
const registration=z.strictObject({
  announcement:z.string().min(1).max(512),
  contact:z.strictObject({name:z.string().min(1).max(100),email:z.email().max(254),
    phone:z.string().regex(/^\+[0-9]{8,15}$/)}),
});
function assess(run:Runtime,signals:z.infer<typeof signalsSchema>,classification:string,pii:boolean) {
  const rows=run.policy({...signals,classification,pii},"risk/decision");
  const [{result:d}]=z.tuple([z.strictObject({result:scoreSchema})]).parse(rows);
  const total=Math.min(100,Object.values(d.factors).reduce((a,b)=>a+b,0));
  if(total!==d.score || d.action!==(total>=75?"deny":total>=50?"review":total>=25?"local_only":"pass"))
    throw Error("Invalid risk result");
  return d;
}
type Stage = {stage:string;status:string};
export async function executeRouting(id:string,body:unknown,token:string|null,ops:Operational,run:Runtime) {
  const names=["Request validation","JWS verification","Registry verification","Data minimization","Dynamic risk","ABAC candidates","Policy Obligations",
    "Risk assessment","Cloud eligibility","Local eligibility","Cloud budget","Local model health",
    "Routing decision","Inference","Output validation","Output policy","Release"];
  const stages:Stage[]=names.map(stage=>({stage,status:"SKIP"}));
  const mark=(i:number,status="PASS")=>{stages[i].status=status;};
  const trace={id,stages,dynamic:null as Score|null,minimization:null as Projection|null,decision:null as RoutingDecision|null,wire:null as RoutingV1|null,v3:null as unknown,
    preview:"SKIP",
    calls:{cloud_simulated:0,cloud_real:0,local:0},cloud_spend_nusd:0 as number|null,cloudTokens:null as number|null,db:null as {writes:number;reserved:number}|null,usage:null as Usage|null,
    reason:"",output:[] as unknown[]};
  const stop=(i:number,reason:string,status="DENY")=>{
    mark(i,status);trace.reason=reason;return {released:false,trace};
  };
  const req=requestSchema.safeParse(body);
  if (!req.success) return stop(0,"INVALID_REQUEST");
  mark(0);
  let approval:Approval|null;
  try { approval=await run.verify(token,req.data.document_id); }
  catch { return stop(1,"VERIFIER_UNAVAILABLE","ERROR"); }
  if (!approval) return stop(1,"INVALID_JWS");
  mark(1);
  let doc:DocumentRecord|undefined;
  try {
    doc=run.lookup(req.data.document_id);
    if (!doc || doc.classification!==approval.classification || doc.sha256!==approval.sha256 ||
        !/^[a-f0-9]{64}$/.test(doc.sha256) || run.digest(doc.text)!==doc.sha256) return stop(2,"REGISTRY_MISMATCH");
  } catch { return stop(2,"REGISTRY_UNAVAILABLE","ERROR"); }
  mark(2);
  const subject=routingSubject.safeParse(approval.subject);
  if (!subject.success) return stop(5,"UNTRUSTED_SUBJECT_ATTRIBUTES");
  if (typeof approval.managedDevice !== "boolean") return stop(5,"UNTRUSTED_DEVICE_ATTRIBUTE");
  const {operation:op}=req.data;
  let dispatchId=req.data.document_id;
  let signals:z.infer<typeof signalsSchema>;
  try {
    signals=signalsSchema.parse(run.signals());
  } catch { return stop(4,"RISK_SIGNALS_INVALID"); }
  if(dispatchId==="registration"){
    // An internal registration can only select an existing, independently
    // signed public document. No new label, storage write or restoration.
    try {
      if(doc.classification!=="internal" || op!=="translate" || subject.data.role!=="employee" ||
        !subject.data.mfa || subject.data.require_review || !approval.managedDevice ||
        subject.data.department!==doc.department || !["finance","engineering"].includes(doc.department) ||
        new TextEncoder().encode(doc.text).length>4096)
        return stop(3,"PROJECTION_DENIED");
      const source=registration.parse(JSON.parse(doc.text));
      const target="announcement";
      const candidate=run.lookup(target);
      const proof=await run.projectionProof?.();
      const permit=proof && await run.verify(proof,target);
      if(!candidate || !permit || permit.classification!=="public" || candidate.classification!=="public" ||
        candidate.sha256!=="c76ccf3347a232db41b4353559fd01f0e4454d7ded12f78a6ca762828da77b84" ||
        permit.sha256!==candidate.sha256 || run.digest(candidate.text)!==candidate.sha256 ||
        source.announcement!==candidate.text || permit.managedDevice!==approval.managedDevice ||
        JSON.stringify(routingSubject.parse(permit.subject))!==JSON.stringify(subject.data))
        return stop(3,"PROJECTION_MISMATCH");
      const rows=run.policy({document_id:dispatchId,operation:op,classification:doc.classification,
        department:doc.department,subject:subject.data,managed_device:approval.managedDevice,
        target,target_class:candidate.classification,target_sha256:candidate.sha256,
        projection_matches:true},"minimize/allow");
      z.tuple([z.strictObject({result:z.literal(true)})]).parse(rows);
      trace.minimization={before:assess(run,signals,doc.classification,true),
        removed:["name","email","phone"],target,digest:candidate.sha256};
      doc=candidate;
      dispatchId=target;
      mark(3);
    } catch {return stop(3,"PROJECTION_DENIED");}
  }
  const pii=/[\w.+-]+@[\w.-]+\.[a-z]{2,}|\+380\d{9}|(?:\d[ -]?){13,19}|DEMO_SECRET/iu.test(doc.text.normalize("NFKC"));
  try {trace.dynamic=assess(run,signals,doc.classification,pii);}
  catch {return stop(4,"RISK_POLICY_INVALID","ERROR");}
  if(pii) return stop(4,"RESIDUAL_PII");
  if(trace.dynamic.action==="deny") return stop(4,"RISK_DENIED");
  if(trace.dynamic.action==="review") return stop(4,"RISK_REVIEW_REQUIRED");
  mark(4,trace.dynamic.action.toUpperCase());
  if(trace.dynamic.action==="local_only")
    ops={...ops,allowed_models:ops.allowed_models.filter(model=>model===localId)};
  const resource={classification:doc.classification,department:doc.department,signature_valid:true};
  const input={...ops,resource,subject:subject.data,operation:op,managed_device:approval.managedDevice,
    input_bytes:new TextEncoder().encode(doc.text).length};
  try {
    trace.v3=run.v3({subject:subject.data,resource,action:op,environment:{
      model:op==="translate"?cloudId:localId,managed_device:approval.managedDevice}});
  } catch { /* v3 shadow only */ }
  let d:RoutingDecision;
  try { d=decideRouting(input,run.evaluate);trace.wire=toRoutingV1(d,input); }
  catch { return stop(5,"INVALID_POLICY_DECISION","ERROR"); }
  let ref:CloudRef|undefined;
  if (d.route==="cloud" && run.edge) {
    // Only the approved synthetic public document may reach the demo edge.
    if (doc.classification!=="public" || op!=="translate" || dispatchId!=="announcement")
      return stop(12,"CLOUD_DISCLOSURE_FORBIDDEN");
    ref=Object.freeze({id,document_id:dispatchId,sha256:doc.sha256,
      estimate:input.cost.estimate,obligations:d.obligations});
    trace.decision=d;
    try {
      const result=await run.edge.preview(ref);
      const remote=parseRoutingV1(result.decision);
      if (result.budgetBlocked && remote.route==="deny" && remote.reason==="NO_AVAILABLE_ROUTE" &&
          remote.eligible.cloud && remote.eligible.local) {
        // Re-evaluate local authorization only for confirmed pre-dispatch budget exhaustion.
        const blocked={...input,cost:{...input.cost,remaining:0}};
        d=decideRouting(blocked,run.evaluate);
        if (d.route==="cloud") throw Error("Budget mismatch");
        trace.wire=toRoutingV1(d,blocked);
        trace.preview="BUDGET_EXHAUSTED";
      } else if (remote.route==="cloud" && JSON.stringify(remote)===JSON.stringify(trace.wire)) {
        trace.preview="PASS";
      } else {
        trace.preview="DENY";
        return stop(12,"CLOUD_PREVIEW_DISAGREES");
      }
    } catch {
      trace.preview="ERROR";
      return stop(12,"CLOUD_PREVIEW_UNAVAILABLE","ERROR");
    }
  }
  trace.decision=d;
  mark(5,d.eligibility.cloud.security==="ABAC_DENIED" && d.eligibility.local.security==="ABAC_DENIED"?"DENY":"PASS");
  mark(6,d.reason==="REVIEW_REQUIRED" || d.reason==="OBLIGATIONS_UNAVAILABLE"?"DENY":
    [d.eligibility.cloud.security,d.eligibility.local.security].includes("ELIGIBLE")?"PASS":"SKIP");
  mark(7,d.risk.level.toUpperCase());
  mark(8,d.eligibility.cloud.security);mark(9,d.eligibility.local.security);
  mark(10,d.cost.cloud_policy);mark(11,ops.available.local?"PASS":"UNAVAILABLE");
  mark(12,d.route.toUpperCase());
  trace.reason=trace.dynamic.action==="local_only" && d.reason==="MODEL_NOT_ALLOWED" ?
    "RISK_LOCAL_ONLY" : d.reason;
  if (!d.allow) return {released:false,trace};
  if (d.route==="cloud") {
    // Privacy boundary even if a future policy or evaluator returns a bad decision.
    if (doc.classification!=="public" || op!=="translate") return stop(13,"CLOUD_DISCLOSURE_FORBIDDEN");
    if (!run.edge && run.cloudPreview) {
      trace.preview="DENY";
      try {
        const remote=parseRoutingV1(await run.cloudPreview(Object.freeze({document_id:dispatchId})));
        if (remote.route!=="cloud" || !remote.eligible.cloud ||
            Object.entries(d.obligations).some(([key,value])=>Object.entries(remote.obligations)
              .find(([field])=>field===key)?.[1]!==value)) return stop(13,"CLOUD_PREVIEW_DISAGREES");
        trace.preview="PASS";
      } catch {
        trace.preview="ERROR";
        return stop(13,"CLOUD_PREVIEW_UNAVAILABLE","ERROR");
      }
    }
  }
  if (run.edge?.previewOnly) {
    trace.reason="PREVIEW_ONLY";
    return {released:false,trace};
  }
  let generated:Inference;
  try {
    if (d.route==="cloud") {
      if (run.edge) {
        if (!ref || trace.preview!=="PASS") return stop(13,"CLOUD_PREVIEW_REQUIRED");
        trace.calls.cloud_real++;
        trace.cloud_spend_nusd=null;
        const result=await run.edge.execute(ref);
        trace.cloud_spend_nusd=result.estimated;
        trace.cloudTokens=result.tokens;
        trace.db={writes:result.writes,reserved:result.reserved};
        generated={raw:result.raw};
      } else {
        trace.calls.cloud_simulated++;
        generated=await run.cloudSimulation(d.obligations);
      }
    } else {
      trace.calls.local++;
      generated=await run.localInference(doc.text,op,d.obligations);
      const usage=z.strictObject({prompt_tokens:uint,completion_tokens:uint,duration_ms:uint}).safeParse(generated.usage);
      if (usage.success) trace.usage=usage.data;
      if (trace.usage && trace.usage.completion_tokens > d.obligations.max_tokens) return stop(13,"TOKEN_LIMIT_EXCEEDED");
    }
  } catch {return stop(13,"INFERENCE_FAILED","ERROR");}
  mark(13,trace.calls.cloud_simulated||generated.simulated?"SIMULATED":"PASS");
  let checked:Output;
  try { checked=run.validate(generated.raw,doc.text,op,subject.data.role); }
  catch {return stop(14,"OUTPUT_POLICY_UNAVAILABLE","ERROR");}
  trace.output=checked.steps??[];
  mark(14,checked.allow?"PASS":"FAIL");
  if (!checked.allow || typeof checked.text!=="string" || !checked.text.trim())
    return stop(15,checked.error??"OUTPUT_DENIED");
  mark(15,"ALLOW");mark(16);
  return {released:true,text:checked.text,trace};
}

/** Local authority runs before any optional edge transport. */
export const coordinateRouting = executeRouting;
