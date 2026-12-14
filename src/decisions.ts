import { readObligations } from "./obligations";
import { loadPolicy } from "@open-policy-agent/opa-wasm";
import legacy from "../build/legacy.wasm";
import abac from "../build/abac.wasm";

export const cloudModel = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";

export async function evaluator(module: WebAssembly.Module) {
  const policy = await loadPolicy(module);
  return (input: unknown): boolean => {
    const rows = policy.evaluate(input);
    if (!Array.isArray(rows) || rows.length !== 1 || typeof rows[0]?.result !== "boolean") {
      throw new Error("Invalid policy result");
    }
    return rows[0].result;
  };
}

export const legacyPolicy = () => evaluator(legacy);
export const abacPolicy = () => evaluator(abac);

export async function structuredPolicy() {
  const policy = await loadPolicy(abac);
  return (input:unknown) => readObligations(policy.evaluate(input,"abac/decision"));
}
