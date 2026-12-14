import { request } from 'node:http';
import { performance } from 'node:perf_hooks';
import { cloudId,localId } from '../src/routing.ts';
import { instructions,jsonSchema,readEnvelope } from '../src/output.ts';

const tag='qwen3:1.7b';
const modelDigest='8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7';
export const registry = Object.freeze([
  {id:cloudId,tag:null,provider:'cloudflare',trust_zone:'public-only',
    classifications:['public'],operations:['translate'],max_tokens:80,structured_output:true,
    cost:{source:'existing cost lab estimate',currency:'nano-USD',simulation:'unless hybrid execution is explicitly enabled'}},
  {id:localId,tag,digest:modelDigest,provider:'ollama-loopback',trust_zone:'local',
    classifications:['public','internal'],operations:['translate','summarize'],max_tokens:150,structured_output:true,
    cost:{source:'tokens + inference duration; electricity/hardware not priced',currency:null,simulation:false}},
]);

function localCall(path,body,timeout) {
  return new Promise((resolve,reject)=>{
    const data=body===undefined?null:JSON.stringify(body);
    const req=request({hostname:'127.0.0.1',port:11434,path,method:data?'POST':'GET',agent:false,
      signal:AbortSignal.timeout(timeout),headers:data?{'Content-Type':'application/json','Content-Length':Buffer.byteLength(data)}:{}},res=>{
      if (res.statusCode!==200) {res.destroy();reject(Error('Local upstream refused'));return;}
      const reader=new ReadableStream({
        start(controller) {
          res.on('data',chunk=>controller.enqueue(new Uint8Array(chunk)));
          res.on('end',()=>controller.close());
          res.on('error',err=>controller.error(err));
        },
        cancel(){res.destroy();}
      });
      readEnvelope(new Response(reader)).then(resolve,reject);
    });
    req.on('error',reject);
    req.end(data??undefined);
  });
}

export function createOllama(call=localCall) {
  const isPinned = item => (item?.name===tag||item?.model===tag) &&
    item.digest?.replace(/^sha256:/,'')===modelDigest && !item.remote_host;
  return {
    async health() {
      try {
        const info=await call('/api/version',undefined,1500);
        const list=await call('/api/tags',undefined,2000);
        return {available:typeof info.version==='string' && Array.isArray(list.models) && list.models.some(isPinned),
          version:typeof info.version==='string'?info.version:null,
          tag};
      } catch { return {available:false,version:null,tag}; }
    },
    async infer(text,op,obligations) {
      if (obligations.route!=='local' || obligations.model!==localId ||
          obligations.validate_output!==true || obligations.require_review!==false ||
          !['translate','summarize'].includes(op) || !Number.isInteger(obligations.max_tokens) ||
          obligations.max_tokens<1 || obligations.max_tokens>150) throw Error('Invalid local obligations');
      // The demo contains fixed synthetic announcements. Facts are extracted only from
      // the hash-verified synthetic source, not from the client or output.
      const time=text.match(/\b[0-2][0-9]:[0-5][0-9]\b/)?.[0];
      if (!time || !/\bFriday\b/i.test(text)) throw Error('Unknown synthetic fixture');
      const directive=op==='translate'?'Переклади анонс. У цьому прикладі open workshop означає відкрита майстерня.':'Для internal workshop обов’язкова назва «Внутрішня майстерня». Формат поля text — «Внутрішня майстерня відбудеться у п’ятницю о '+time+'.»';
      const system=directive+' Напиши одним реченням українською, що відбудеться. Обов’язково вжий саме фрагмент «у п’ятницю о '+
        time+'» один раз. Не називай іншого дня і не додавай цифр. '+instructions;
      const start=performance.now();
      const result=await call('/api/chat',{model:tag,stream:false,think:false,format:jsonSchema,
        options:{temperature:0,seed:42,num_predict:obligations.max_tokens,num_ctx:2048},
        messages:[{role:'system',content:system},{role:'user',content:text}]},35000);
      if(result.done!==true||result.done_reason!=='stop'||typeof result.message?.content!=='string'||
         ![result.prompt_eval_count,result.eval_count].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=1e9)) throw Error('Incomplete local response');
      return {raw:result.message.content,usage:{prompt_tokens:result.prompt_eval_count,
        completion_tokens:result.eval_count,duration_ms:Math.round(performance.now()-start)}};
    }
  };
}
