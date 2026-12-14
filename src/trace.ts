import type { OutputStep } from "./output";
export type Step = { stage: string; status: "PASS" | "ALLOW" | "DENY" | "STOP" | "ERROR" | "SKIP" };
export function decisionTrace(request: Request, mock: boolean) {
  const enabled = request.headers.get("X-Demo-Trace") === "1";
  const steps: Step[] = [
    "Request", "JWS · Ed25519 / iss / aud / exp / ID",
    mock ? "Fixture" : "D1 · label + digest", "OPA v2 · ABAC", "v3 · Policy Obligations", "Configuration",
    mock ? "Fixture bytes" : "R2 · GET", "SHA-256 / UTF-8", "OPA v4 · risk routing", "OPA · cost/decision", mock ? "Budget · simulated" : "D1 · daily reservation", mock ? "Fixture" : "AI Gateway", "Response format", "Output evaluator"
  ].map(stage => ({stage, status:"SKIP"}));
  let index = 0;
  const trace = {
    budget:undefined as undefined | {writes?:number;reserved?:number;limits:{writes:number;reserved:number}},
    routeState:undefined as undefined | Record<string,boolean>,routing:undefined as undefined | import("./cloud-route").RouteDecision,decision:undefined as undefined | import("./obligations").Decision,inferenceIndex:11,cost:undefined as undefined | Awaited<ReturnType<typeof import("./cost").authorizeCost>>,output:[] as OutputStep[], cloudDlp:mock ? "N/A" : "UNVERIFIED",id:crypto.randomUUID() as string, steps, comparison:undefined as undefined | {v1:boolean;v2:boolean}};
  function reply(data:object, status:number) {
    return Response.json(enabled ? {...data,trace} : data,{status,headers:{"Cache-Control":"no-store"}});
  }
  return {
    enabled, trace, reply,
    pass(status: "PASS" | "ALLOW" | "DENY" = "PASS") { steps[index++].status = status; },
    fail(status:number,error:string) {
      steps[index].status = status >= 500 ? "ERROR" : status === 429 || status === 403 ? "DENY" : "STOP";
      return reply({allow:false,error},status);
    },
    release(result:{steps:OutputStep[];text?:string;error?:string}, mode:string) {
      steps[index].status = "PASS";
      trace.output = result.steps;
      return result.text ? reply({allow:true,mode,response:result.text},200)
        : reply({allow:false,error:result.error},403);
    },

  };
}
