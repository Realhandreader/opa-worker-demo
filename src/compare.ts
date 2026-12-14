import { abacPolicy, cloudModel, legacyPolicy } from "./decisions";

const subject = {role:"employee", department:"finance", mfa:true};
const resource = {classification:"public", department:"finance", signature_valid:true};
const environment = {model:cloudModel, managed_device:true};
const announcement = {subject, resource, action:"translate", environment};
const internal = {
  subject, resource:{...resource, classification:"internal"}, action:"summarize",
  environment:{...environment, model:"internal-llm"}
};

// Only synthetic inputs. No client-supplied identity, storage or inference.
const cases = {
  public: announcement,
  no_mfa: {...announcement, subject:{...subject, mfa:false}},
  unmanaged: {...announcement, environment:{...environment, managed_device:false}},
  guest: {...announcement, subject:{...subject, role:"guest"}},
  unsigned: {...announcement, resource:{...resource, signature_valid:false}},
  wrong_action: {...announcement, action:"summarize"},
  wrong_model: {...announcement, environment:{...environment, model:"other"}},
  internal,
  other_team: {...internal, subject:{...subject, department:"engineering"}},
  internal_cloud: {...internal, environment},
  confidential: {...internal, resource:{...internal.resource, classification:"confidential"}}
};

export default {
  async fetch(request: Request) {
    if (new URL(request.url).pathname !== "/compare") return new Response(null,{status:404});
    if (request.method !== "GET") return new Response(null,{status:405,headers:{Allow:"GET"}});
    try {
      const [v1,v2] = await Promise.all([legacyPolicy(),abacPolicy()]);
      const results = Object.entries(cases).map(([scenario,input]) => {
        const old = v1({classification:input.resource.classification});
        const current = v2(input);
        return {scenario, input, v1:old, v2:current, trace:[
          {stage:"OPA v1 · classification",status:old ? "ALLOW" : "DENY"},
          {stage:"OPA v2 · ABAC",status:current ? "ALLOW" : "DENY"}
        ]};
      });
      return Response.json({simulation:true,results});
    } catch {
      return Response.json({error:"Policy unavailable"},{status:503});
    }
  }
};
