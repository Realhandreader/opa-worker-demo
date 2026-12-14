import gateway from "./gateway";
import {examples,router} from "./cloud-route";

// Only fixed synthetic examples are public. No caller-controlled scenario data.
export default {
  async fetch(request:Request, env:Parameters<typeof gateway.fetch>[1]) {
    const path=new URL(request.url).pathname;
    if (path==="/v1/routing" && request.method==="GET") {
      try {
        const evaluate=await router();
        const results=Object.entries(examples()).map(([scenario,input])=>({scenario,input,decision:evaluate(input)}));
        return Response.json({simulation:true,inference_calls:0,results},{headers:{"Cache-Control":"public,max-age=60"}});
      } catch { return new Response("Policy unavailable",{status:503}); }
    }
    if (path!=="/ai" && path!=="/v1/route") return new Response(null,{status:404});
    if (request.method!=="POST") return new Response(null,{status:405});
    if (!request.headers.has("X-Label-JWS")) return new Response(null,{status:401});
    const length=Number(request.headers.get("Content-Length"));
    if (!Number.isInteger(length) || length<1 || length>256) return new Response(null,{status:413});
    if (!env.AI || env.MODE!=="edge") return new Response(null,{status:503});
    return gateway.fetch(request,env);
  }
};
