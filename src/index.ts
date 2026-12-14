import { loadPolicy } from "@open-policy-agent/opa-wasm";
import policyWasm from "../build/policy.wasm";

export default {
  async fetch(request: Request): Promise<Response> {
    // HTTP method validation
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "POST" }
      });
    }

    // JSON syntax validation
    let input: unknown;

    try {
      input = await request.json();
    } catch {
      return Response.json(
        { allow: false, error: "Invalid JSON" },
        { status: 400 }
      );
    }

    try {
      const policy = await loadPolicy(policyWasm);
      const result = policy.evaluate(input);

      // Policy result structure and type validation
      if (
        !Array.isArray(result) ||
        result.length !== 1 ||
        typeof result[0]?.result !== "boolean"
      ) {
        throw new Error("Invalid policy result");
      }

      const allow = result[0].result;

      return Response.json({ allow });
    } catch (error) {
      console.error("Policy execution failed", error);

      return Response.json(
        { allow: false, error: "Policy execution failed" },
        { status: 500 }
      );
    }
  }
};