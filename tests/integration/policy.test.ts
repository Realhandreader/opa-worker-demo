import { describe, it, expect } from "vitest";
import worker from "../../src/index";

function createRequest(input: unknown): Request {
  return new Request("http://localhost", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  });
}

describe("Policy Worker", () => {
  describe("Authorization decisions", () => {
    it.each([
      ["public data", { classification: "public" }, true],
      ["confidential data", { classification: "confidential" }, false],
      ["restricted data", { classification: "restricted" }, false],
      ["unknown classification", { classification: "unknown" }, false],
      ["missing classification", {}, false],
      ["empty classification", { classification: "" }, false],
      ["null classification", { classification: null }, false],
      ["numeric classification", { classification: 123 }, false],
      ["boolean classification", { classification: true }, false],
      ["array classification", { classification: ["public"] }, false],
      ["object classification", { classification: { value: "public" } }, false],
      ["uppercase classification", { classification: "PUBLIC" }, false],
      ["classification with whitespace", { classification: " public " }, false]
    ])("%s", async (_, input, expected) => {
      const request = createRequest(input);
      const response = await worker.fetch(request);

      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ allow: expected });
    });
  });

  describe("HTTP method validation", () => {
    it.each(["GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])(
      "rejects %s requests",
      async (method) => {
        const request = new Request("http://localhost", { method });
        const response = await worker.fetch(request);

        expect(response.status).toBe(405);
        expect(response.headers.get("Allow")).toBe("POST");
      }
    );
  });

  describe("JSON syntax validation", () => {
    it.each([
      ["invalid JSON", "hello"],
      ["malformed JSON", '{"classification":'],
      ["empty body", ""]
    ])("rejects %s", async (_, body) => {
      const request = new Request("http://localhost", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body
      });

      const response = await worker.fetch(request);

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        allow: false,
        error: "Invalid JSON"
      });
    });
  });
});
import cases from "../decision-cases.json";
import { readDecision } from "../../src/index";

describe("Shared native OPA and Worker decisions", () => {
  it.each(cases)("$name", async ({ input, expected }) => {
    const request = new Request("http://localhost/v1/decide", {
      method: "POST",
      body: JSON.stringify(input),
    });
    const response = await worker.fetch(request);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(expected);
  });

  it("rejects extra fields on the label-only endpoint", async () => {
    const response = await worker.fetch(new Request("http://localhost/v1/decide", {
      method: "POST",
      body: JSON.stringify({ labels: ["public"], prompt: "synthetic" }),
    }));
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ route: "deny" });
  });

  it.each([undefined, [{result:false}], [{result:[]}], [{result:{route:"cloud",reason:"wrong"}}]])(
    "rejects malformed Wasm result %#", (value) => expect(() => readDecision(value)).toThrow()
  );
});
