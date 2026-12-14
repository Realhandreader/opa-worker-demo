import { describe, expect, it, vi } from "vitest";
import worker from "../../src/index";

const key = "a".repeat(64);
const trace = "abcd12345678abcd";
const req = (body: object, bearer = key) =>
  new Request("https://localhost/v1/demo-infer", {
    method: "POST",
    headers: { Authorization: "Bearer " + bearer, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

describe("Synthetic cloud inference", () => {
  const input = { scenario: "museum", trace };
  const envWith = (run: ReturnType<typeof vi.fn>) => ({
    DEMO_GATEWAY_ID: "demo-ai-gateway", DEMO_INFER_KEY: key, AI: { run } as unknown as Ai,
  });
  it("does not invoke the binding without the correct credential", async () => {
    const run = vi.fn();
    expect((await worker.fetch(req(input,"b".repeat(64)),envWith(run))).status).toBe(401);
    expect(run).not.toHaveBeenCalled();
  });
  it.each([{...input,prompt:"raw"}, {...input,labels:["public"]}, {...input,scenario:"anything"}, {...input,trace:"untrusted"}])(
    "rejects arbitrary payload %#", async (body) => {
      const run = vi.fn();
      expect((await worker.fetch(req(body),envWith(run))).status).toBe(400);
      expect(run).not.toHaveBeenCalled();
    },
  );
  it("uses the configured gateway for a predefined prompt without cache or logs", async () => {
    const run = vi.fn().mockResolvedValue({ response: "10:00" });
    const r = await worker.fetch(req(input),envWith(run));
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({gateway:"demo-ai-gateway",route:"cloud",trace_id:trace,answer:"10:00"});
    expect(run).toHaveBeenCalledWith("@cf/mistralai/mistral-small-3.1-24b-instruct",
      expect.objectContaining({messages:[{role:"user",content:expect.stringContaining("Каштан")}],max_tokens:64,stream:false}),
      {gateway:{id:"demo-ai-gateway",skipCache:true,collectLog:false}});
  });
  it.each([[2029,"dlp_blocked_request"],[2030,"dlp_blocked_response"]])(
    "fails closed on DLP error %s, without retry", async (code, error) => {
      const run = vi.fn().mockRejectedValue({code});
      const r = await worker.fetch(req({...input,scenario:"dlp-test"}),envWith(run));
      expect(r.status).toBe(403);
      expect(await r.json()).toEqual({error,trace_id:trace});
      expect(run).toHaveBeenCalledTimes(1);
    },
  );
  it("fails closed when gateway config is missing", async () => {
    const run = vi.fn();
    const r = await worker.fetch(req(input),{...envWith(run),DEMO_GATEWAY_ID:undefined});
    expect(r.status).toBe(503);
    expect(run).not.toHaveBeenCalled();
  });
});
