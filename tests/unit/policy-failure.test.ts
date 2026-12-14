import { describe, it, expect, vi, beforeEach } from "vitest";
import { loadPolicy } from "@open-policy-agent/opa-wasm";
import worker from "../../src/index";

vi.mock("@open-policy-agent/opa-wasm", () => ({
  loadPolicy: vi.fn()
}));

function createRequest(): Request {
  return new Request("http://localhost", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ classification: "public" })
  });
}

async function expectFailClosed() {
  const response = await worker.fetch(createRequest());

  expect(response.status).toBe(503);
  expect(await response.json()).toEqual({
    allow: false,
    error: "Policy execution failed"
  });
}

describe("Policy Worker fail-closed behavior", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  describe("Policy execution failures", () => {
    it("denies access when policy loading fails", async () => {
      vi.mocked(loadPolicy).mockRejectedValueOnce(
        new Error("Wasm loading failed")
      );

      await expectFailClosed();
    });

    it("denies access when policy evaluation fails", async () => {
      vi.mocked(loadPolicy).mockResolvedValueOnce({
        evaluate: vi.fn().mockImplementation(() => {
          throw new Error("Policy evaluation failed");
        })
      } as unknown as Awaited<ReturnType<typeof loadPolicy>>);

      await expectFailClosed();
    });
  });

  describe("Invalid policy results", () => {
    it.each([
      ["undefined result", undefined],
      ["null result", null],
      ["non-array result", { result: true }],
      ["empty result array", []],
      ["multiple results", [{ result: true }, { result: false }]],
      ["null result item", [null]],
      ["missing result property", [{}]],
      ["undefined decision", [{ result: undefined }]],
      ["null decision", [{ result: null }]],
      ["string decision", [{ result: "true" }]],
      ["numeric decision", [{ result: 1 }]],
      ["array decision", [{ result: [true] }]],
      ["object decision", [{ result: { allow: true } }]]
    ])("denies access for %s", async (_, result) => {
      vi.mocked(loadPolicy).mockResolvedValueOnce({
        evaluate: vi.fn().mockReturnValue(result)
      } as unknown as Awaited<ReturnType<typeof loadPolicy>>);

      await expectFailClosed();
    });
  });
});