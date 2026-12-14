import { z } from "zod";

export const schema = z.strictObject({ text: z.string().min(1), language: z.literal("uk") });
export const jsonSchema = z.toJSONSchema(schema);
export const instructions = 'Return only JSON with exactly two fields: {"text":"...","language":"uk"}. Write the text in Ukrainian. Preserve all numbers, HH:MM times and weekdays exactly in meaning. No commentary.';
export type Operation = "translate" | "summarize";
export type OutputStep = {stage:string;status:"PASS"|"FAIL"|"ALLOW"|"DENY"|"SKIP"};
const encoder = new TextEncoder();

// This demo checks the numeric facts and weekday of the workshop, not semantic equivalence.
function preservesFacts(source:string,text:string) {
  const numbers = (s:string) => (s.match(/\d+(?::\d+)?/g) ?? []).sort().join("|");
  const days = text.toLowerCase().match(/понеділ|вівтор|серед[ауи]|четвер|п[’'ʼ`]?ятниц|субот|неділ|monday|tuesday|wednesday|thursday|friday|saturday|sunday/gu) ?? [];
  return numbers(source) === numbers(text) && (!/Friday/i.test(source) ||
    (days.length === 1 && days[0].endsWith("ятниц")));
}

export function inspectOutput(raw:unknown, source:string, operation:Operation, audience:unknown,
                              evaluate:(input:unknown)=>boolean) {
  const steps:OutputStep[] = [];
  const size = typeof raw === "string" && encoder.encode(raw).length <= 2048;
  let obj:unknown;
  if (size) {
    try { obj = JSON.parse(raw); } catch { /* denied below */ }
  }
  const data = schema.safeParse(obj).data;
  const text = data?.text.normalize("NFC") ?? "";
  const valid = !!text.trim() && /[А-Яа-яІіЇїЄєҐґ]/u.test(text);
  const normalized = text.normalize("NFKC");
  // Scene D uses a fixed approved Ukrainian event name. Constrain the
  // entire sentence so that mentioning the name in a correction cannot pass.
  const internalWorkshop = operation==="summarize" && /\binternal workshop\b/i.test(source);
  const titleOk = !internalWorkshop || /^внутрішня майстерня(?: (?:відбудеться|починається|розпочнеться))? [ув] п[’'ʼ]ятницю о \d{1,2}:\d{2}[.!]?$/iu.test(normalized.trim().replace(/ +/g," "));
  const checks = {
    size_valid:size,
    schema_valid:valid,
    dlp_clear:valid && !/DEMO_SECRET|[\w.+-]+@[\w.-]+\.[a-z]{2,}|(?:\d[ -]?){13,19}|\+380\d{9}/iu.test(normalized),
    facts_preserved:valid && preservesFacts(source,normalized),
    links_clear:valid && !/(?:[a-z][\w+.-]*:|www\.|[a-z0-9-]+\.[a-z]{2,}\b)/iu.test(normalized),
    terminal_safe:valid && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(text)
  };
  const names = ["Size","JSON schema / uk","Local DLP","Time / weekday / numbers","Links","Terminal controls"];
  const reasons = ["SIZE_LIMIT","INVALID_SCHEMA","DLP_MATCH","FACT_MISMATCH","UNEXPECTED_LINK","UNSAFE_TERMINAL"];
  const flags = Object.values(checks);
  flags.forEach((ok,i)=>steps.push({stage:names[i],status:(!size && i>0 || !valid && i>1)?"SKIP":ok?"PASS":"FAIL"}));
  if (internalWorkshop) steps.push({stage:"Approved event name and sentence",status:!valid?"SKIP":titleOk?"PASS":"FAIL"});
  // Include the title in the evidence sent to output.rego as well as the PEP.
  const evidence={...checks,facts_preserved:checks.facts_preserved && titleOk};
  const allow = evaluate({operation,audience,destination:"terminal",checks:evidence}) === true && flags.every(Boolean) && titleOk;
  steps.push({stage:"OPA · output/allow",status:allow?"ALLOW":"DENY"},
             {stage:"Release to terminal",status:allow?"PASS":"SKIP"});
  return allow ? {allow,steps,text} : {allow,steps,error:reasons[flags.indexOf(false)] ?? (titleOk?"OUTPUT_DENIED":"EVENT_NAME_OR_FORMAT_MISMATCH")};
}

// Cap the provider envelope before parsing. Do not reflect upstream errors or partial data.
export async function readEnvelope(response:Response) {
  const reader = response.body?.getReader();
  if (!reader) throw Error("Missing envelope");
  const buffer = new Uint8Array(16384);
  let length = 0;
  try {
    for (;;) {
      const {value,done} = await reader.read();
      if (done) break;
      if (length + value.length > buffer.length) {
        await reader.cancel();
        throw Error("Envelope too large");
      }
      buffer.set(value,length);
      length += value.length;
    }
  } finally { reader.releaseLock(); }
  return JSON.parse(new TextDecoder("utf-8",{fatal:true,ignoreBOM:false}).decode(buffer.subarray(0,length)));
}
