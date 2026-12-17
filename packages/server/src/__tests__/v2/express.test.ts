import { describe, expect, it, vi } from "vitest";
import { requireServiceProof, serviceProofEndpoint } from "../../v2/express.js";
import type { X401ServiceVerifier } from "../../v2/service-verifier.js";

function res() {
  const r = {
    statusCode: 0,
    headers: {} as Record<string, string>,
    body: undefined as unknown,
    status(c: number) { r.statusCode = c; return r; },
    set(k: string, v: string) { r.headers[k] = v; return r; },
    json(b: unknown) { r.body = b; return r; },
  };
  return r;
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe("requireServiceProof", () => {
  it("lets the call through with the agent on req.x401Agent, passing the tool, amount and destination it reads", async () => {
    const agent = { agentDid: "did:zid:a" };
    const handleCall = vi.fn(async () => ({ allowed: true as const, agent }));
    const mw = requireServiceProof({ handleCall } as unknown as X401ServiceVerifier, {
      tool: "PlaceOrder",
      amount: (req) => ({ value: String(req.body && (req.body as { total: string }).total), currency: "MYR" }),
      destination: () => "acct-1",
      claims: ["ownerName"],
      serviceReference: () => "order-1",
    });
    const req = { headers: { a: "b" }, body: { total: "5" } } as Record<string, unknown>;
    const next = vi.fn();
    mw(req as never, res() as never, next);
    await flush();
    expect(handleCall).toHaveBeenCalledWith({ tool: "PlaceOrder", headers: { a: "b" }, amount: { value: "5", currency: "MYR" }, destination: "acct-1", claims: ["ownerName"], serviceReference: "order-1" });
    expect(next).toHaveBeenCalledWith();
    expect(req.x401Agent).toBe(agent);
  });

  it("resolves the tool from the request and sends the reply when the call is not allowed", async () => {
    const handleCall = vi.fn(async () => ({ allowed: false as const, reply: { status: 401, headers: { "PROOF-REQUEST": "abc" }, body: { x401Version: 2 } } }));
    const mw = requireServiceProof({ handleCall } as unknown as X401ServiceVerifier, { tool: (req) => String((req as { params: { t: string } }).params.t) });
    const r = res();
    const next = vi.fn();
    mw({ headers: {}, params: { t: "GetPrices" } } as never, r as never, next);
    await flush();
    expect(handleCall).toHaveBeenCalledWith({ tool: "GetPrices", headers: {} });
    expect(next).not.toHaveBeenCalled();
    expect(r.statusCode).toBe(401);
    expect(r.headers["PROOF-REQUEST"]).toBe("abc");
    expect(r.body).toEqual({ x401Version: 2 });
  });

  it("passes an unexpected error to next", async () => {
    const boom = new Error("boom");
    const mw = requireServiceProof({ handleCall: async () => { throw boom; } } as unknown as X401ServiceVerifier, { tool: "T" });
    const next = vi.fn();
    mw({ headers: {} } as never, res() as never, next);
    await flush();
    expect(next).toHaveBeenCalledWith(boom);
  });
});

describe("serviceProofEndpoint", () => {
  it("hands the parsed body to handleProof and sends its reply", async () => {
    const handleProof = vi.fn(async () => ({ status: 503, headers: { "Retry-After": "3" }, body: { code: "VERIFIER_UNAVAILABLE" } }));
    const h = serviceProofEndpoint({ handleProof } as unknown as X401ServiceVerifier);
    const r = res();
    h({ headers: {}, body: { challengeId: "c" } } as never, r as never, vi.fn());
    await flush();
    expect(handleProof).toHaveBeenCalledWith({ challengeId: "c" });
    expect(r.statusCode).toBe(503);
    expect(r.headers["Retry-After"]).toBe("3");
  });

  it("passes an unexpected error to next", async () => {
    const boom = new Error("boom");
    const h = serviceProofEndpoint({ handleProof: async () => { throw boom; } } as unknown as X401ServiceVerifier);
    const next = vi.fn();
    h({ headers: {}, body: {} } as never, res() as never, next);
    await flush();
    expect(next).toHaveBeenCalledWith(boom);
  });
});
