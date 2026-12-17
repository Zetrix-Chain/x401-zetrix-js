/**
 * Fixes from the pre-MR reviews: action id case, strict call amount and destination, failures after AVG's answer,
 * challengeId on INVALID_REQUEST, no internals in error bodies (onProblem instead), DENY always 403, bounded stores,
 * single-flight Registry and JWKS reads, and concurrent use of one token or one action id.
 */
import { describe, expect, it, vi } from "vitest";
import { RegistryToolCatalog } from "../../v2/registry-card.js";
import { X401ServiceVerifier, type CallResult, type HttpReply } from "../../v2/service-verifier.js";
import { InMemoryActionLedger, InMemoryChallengeStore, InMemoryTokenStore } from "../../v2/stores.js";
import { VerdictVerifier } from "../../v2/verdict.js";
import {
  ACTION_ID,
  AUDIENCE,
  AVG_URL,
  baseConfig,
  card,
  decodeHeader,
  fakeWorld,
  goodValues,
  jsonResponse,
  newKey,
  proofBody,
  proofResponseHeader,
  REGISTRY_URL,
  SERVICE_DID,
  signVerdict,
  verdictPayload,
  type FakeWorld,
} from "./helpers.js";

const UPPER = ACTION_ID.toUpperCase();

function setup(opts: Record<string, unknown> = {}, cfg: Record<string, unknown> = {}, wrap?: (w: FakeWorld) => typeof fetch) {
  const w = fakeWorld();
  let now = Date.now();
  const v = new X401ServiceVerifier({ ...baseConfig, ...cfg } as never, { fetch: wrap ? wrap(w) : (w.fetch as typeof fetch), now: () => now, ...opts });
  return { w, v, tick: (ms: number) => (now += ms) };
}
const reply = (r: CallResult): HttpReply => {
  if (r.allowed) throw new Error("expected a reply");
  return r.reply;
};
const avgCalls = (w: FakeWorld, path: string) => w.calls.filter((c) => c.url === `${AVG_URL}${path}`);
const bodyOf = (c: { init?: RequestInit }) => JSON.parse(String(c.init?.body)) as Record<string, unknown>;
const terms = (tool: string, endpoint: string, extra: Record<string, unknown> = {}) => JSON.stringify([{ tool, endpoint, enable: true, ...extra }]);
const tokenOf = (r: HttpReply) => (r.body as { proofToken: string }).proofToken;

async function challengeId(v: X401ServiceVerifier, call: Parameters<X401ServiceVerifier["handleCall"]>[0]) {
  const r = reply(await v.handleCall(call));
  expect(r.status).toBe(401);
  return (decodeHeader(r.headers["PROOF-REQUEST"] as string) as { challenge: { challengeId: string } }).challenge.challengeId;
}

describe("action id case (AVG lower-cases it)", () => {
  it("Tier 1: an upper-case action id gets a token, and the call goes through with the lower-case id", async () => {
    const { w, v } = setup();
    w.verdict = { policyTerms: terms("GetBalance", "/v1/balance") };
    const id = await challengeId(v, { tool: "GetBalance", headers: { "x401-action-id": UPPER } });
    expect(bodyOf(avgCalls(w, "/v1/challenge")[0]!).actionId).toBe(ACTION_ID);
    const proof = await v.handleProof(proofBody(id));
    expect(proof.status).toBe(200);
    const ok = await v.handleCall({ tool: "GetBalance", headers: { "x401-action-id": UPPER, "proof-response": proofResponseHeader(id, tokenOf(proof)) } });
    expect(ok).toMatchObject({ allowed: true, agent: { actionId: ACTION_ID } });
    const again = reply(await v.handleCall({ tool: "GetBalance", headers: { "x401-action-id": ACTION_ID } }));
    expect(again.body).toMatchObject({ code: "ACTION_ID_REUSED" });
  });

  it("Tier 0: the same action id in another case does not run twice", async () => {
    const { v } = setup();
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const pr = proofResponseHeader(id, tokenOf(await v.handleProof(proofBody(id))));
    expect((await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": pr } })).allowed).toBe(true);
    const twice = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": UPPER, "proof-response": pr } }));
    expect(twice.status).toBe(409);
  });
});

describe("call amount and destination are checked before AVG is asked", () => {
  it.each([
    ["a number value", { value: 125.5, currency: "MYR" }],
    ["a lower-case currency", { value: "1.00", currency: "myr" }],
    ["a value with letters", { value: "1e3", currency: "MYR" }],
    ["valued false with more fields", { valued: false, value: "1.00" }],
    ["valued true without a value", { valued: true, currency: "MYR" }],
    ["not an object", "10.00"],
  ])("refuses %s with 400 INVALID_REQUEST", async (_n, amount) => {
    const { w, v } = setup();
    const r = reply(await v.handleCall({ tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID }, amount: amount as never }));
    expect(r.status).toBe(400);
    expect(r.body).toMatchObject({ code: "INVALID_REQUEST" });
    expect(avgCalls(w, "/v1/challenge")).toHaveLength(0);
  });

  it("sends the canonical form of { valued: true, value, currency } to AVG", async () => {
    const { w, v } = setup();
    await v.handleCall({ tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID }, amount: { valued: true, value: "1.00", currency: "MYR" } as never });
    expect(bodyOf(avgCalls(w, "/v1/challenge")[0]!).amount).toEqual({ value: "1.00", currency: "MYR" });
  });

  it("a token for an unvalued call is not good for a valued one", async () => {
    const { w, v } = setup();
    w.verdict = { policyTerms: terms("PlaceOrder", "/v1/orders", { policy: goodValues }) };
    const id = await challengeId(v, { tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID }, amount: { valued: false } });
    const pr = proofResponseHeader(id, tokenOf(await v.handleProof(proofBody(id))));
    const r = reply(await v.handleCall({ tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID, "proof-response": pr }, amount: { valued: true, value: "999.00", currency: "MYR" } as never }));
    expect(r.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it.each([
    ["a number", 42],
    ["blank", ""],
    ["over 200 characters", "a".repeat(201)],
  ])("Tier 4: refuses a destination that is %s", async (_n, destination) => {
    const { w, v } = setup();
    const r = reply(await v.handleCall({ tool: "Withdraw", headers: { "x401-action-id": ACTION_ID }, amount: { valued: false }, destination: destination as never }));
    expect(r.body).toMatchObject({ code: "INVALID_REQUEST" });
    expect(avgCalls(w, "/v1/challenge")).toHaveLength(0);
  });
});

describe("failures around AVG's answer", () => {
  it("AVG's keys cannot be read before the proof is sent: 503, nothing sent to AVG, the challenge stays open", async () => {
    let jwksDown = true;
    const { w, v } = setup({}, {}, (w) => (async (u: string, i?: RequestInit) => (String(u).endsWith("/jwks.json") && jwksDown ? jsonResponse(503, {}) : w.fetch(u, i))) as typeof fetch);
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const r = await v.handleProof(proofBody(id));
    expect(r.status).toBe(503);
    expect(r.body).toMatchObject({ code: "AVG_UNAVAILABLE", challengeId: id });
    expect(avgCalls(w, "/v1/verify")).toHaveLength(0);
    jwksDown = false;
    expect((await v.handleProof(proofBody(id))).status).toBe(200);
  });

  it("the Registry cannot be read when a Tier 1 proof comes in: 503, nothing sent to AVG", async () => {
    const { w, v } = setup({}, { registryCacheSec: 0 });
    const id = await challengeId(v, { tool: "GetBalance", headers: { "x401-action-id": ACTION_ID } });
    w.cardStatus = 500;
    const r = await v.handleProof(proofBody(id));
    expect(r.body).toMatchObject({ code: "REGISTRY_UNAVAILABLE", challengeId: id });
    expect(avgCalls(w, "/v1/verify")).toHaveLength(0);
  });

  it("after AVG answered, a verdict that cannot be checked is 502 VERDICT_INVALID, and the same action id can get a new challenge", async () => {
    let jwksDown = false;
    const { w, v } = setup({}, {}, (w) => (async (u: string, i?: RequestInit) => (String(u).endsWith("/jwks.json") && jwksDown ? jsonResponse(503, {}) : w.fetch(u, i))) as typeof fetch);
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    // AVG signs with a key the service has not seen, and its key endpoint is down when the service looks it up again.
    const rotated = newKey("k2");
    w.verifyReply = () => {
      jwksDown = true;
      const ch = w.challenges.get(id)!;
      return jsonResponse(200, { verdict: signVerdict(rotated, verdictPayload({ jti: id, challengeId: id, actionId: ch.actionId, tier: ch.tier })) });
    };
    const r = await v.handleProof(proofBody(id));
    expect(r.status).toBe(502);
    expect(r.body).toMatchObject({ code: "VERDICT_INVALID", challengeId: id });
    expect(r.headers["Retry-After"]).toBeUndefined();
    expect(reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } })).status).toBe(401);
  });

  it("a DENY reason that is also a v2 code is still 403", async () => {
    const { w, v } = setup();
    w.verdict = { decision: "DENY", reason: "PROOF_INVALID" };
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const r = await v.handleProof(proofBody(id));
    expect(r.status).toBe(403);
    expect(r.body).toMatchObject({ code: "PROOF_INVALID" });
  });

  it("INVALID_REQUEST names the challenge when the body did", async () => {
    const { v } = setup();
    const r = await v.handleProof({ challengeId: "c1", presentation: {} });
    expect(r.body).toMatchObject({ code: "INVALID_REQUEST", challengeId: "c1" });
  });
});

describe("no internals in error bodies; details go to onProblem", () => {
  it("Registry error: generic message, the status goes to onProblem", async () => {
    const onProblem = vi.fn();
    const { w, v } = setup({ onProblem });
    w.cardStatus = 500;
    const r = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } }));
    expect((r.body as { message: string }).message).not.toMatch(/500/);
    expect(onProblem).toHaveBeenCalledWith(expect.objectContaining({ code: "REGISTRY_UNAVAILABLE", detail: expect.stringMatching(/500/) }));
  });

  it("AVG refuses the service's key: the agent is not told why", async () => {
    const onProblem = vi.fn();
    const { w, v } = setup({ onProblem });
    w.challengeReply = () => jsonResponse(401, { code: "INVALID_API_KEY" });
    const r = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } }));
    expect((r.body as { message: string }).message).not.toMatch(/INVALID_API_KEY|401/);
    expect(JSON.stringify(r.body)).not.toMatch(/INVALID_API_KEY/);
    expect(onProblem).toHaveBeenCalledWith(expect.objectContaining({ code: "CHALLENGE_CREATE_FAILED", detail: expect.stringMatching(/INVALID_API_KEY/) }));
  });

  it("a refused verdict: generic message, the reason goes to onProblem; a throwing onProblem changes nothing", async () => {
    const onProblem = vi.fn(() => {
      throw new Error("log down");
    });
    const { v } = setup({ onProblem }, { audience: "svc_other" });
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const r = await v.handleProof(proofBody(id));
    expect(r.status).toBe(502);
    expect((r.body as { message: string }).message).not.toMatch(/audience/);
    expect(onProblem).toHaveBeenCalledWith(expect.objectContaining({ code: "VERDICT_INVALID", detail: expect.stringMatching(/audience/) }));
  });
});

describe("bounded stores", () => {
  it("each in-memory store drops its oldest entry when full", async () => {
    const c = new InMemoryChallengeStore(() => 0, { maxEntries: 2 });
    for (const id of ["a", "b", "c"]) await c.put({ challengeId: id, challenge: {}, tool: "T", tier: 0, actionId: null, expiresAt: 1000 });
    expect(c.size).toBe(2);
    expect(await c.get("a")).toBeUndefined();
    const t = new InMemoryTokenStore(() => 0, { maxEntries: 1 });
    const agent = { agentDid: "d", tier: 0 as const, tool: "T", actionId: "x", challengeId: "c" };
    await t.put({ token: "t1", challengeId: "c", tier: 0, agent, expiresAt: 1000 });
    await t.put({ token: "t2", challengeId: "c", tier: 0, agent, expiresAt: 1000 });
    expect(await t.get("t1")).toBeUndefined();
    const l = new InMemoryActionLedger(() => 0, { maxEntries: 1 });
    await l.claim("d", "1", 1000);
    await l.claim("d", "2", 1000);
    expect(l.size).toBe(1);
  });

  it("a challenge is kept at most one hour, whatever expiresAt AVG gives", async () => {
    const { w, v, tick } = setup();
    w.challengeReply = () => jsonResponse(201, { challengeId: "long", expiresAt: new Date(Date.now() + 86_400_000).toISOString() });
    await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    tick(3_600_001);
    expect((await v.handleProof(proofBody("long"))).status).toBe(404);
    expect(avgCalls(w, "/v1/verify")).toHaveLength(0);
  });
});

describe("single-flight reads", () => {
  it("concurrent lookups share one Registry read", async () => {
    const f = vi.fn(async () => jsonResponse(200, card()));
    const cat = new RegistryToolCatalog({ registryUrl: REGISTRY_URL, serviceDid: SERVICE_DID, timeoutMs: 1000, cacheSec: 60 }, { fetch: f as never });
    await Promise.all([cat.lookup("GetPrices"), cat.lookup("PlaceOrder"), cat.lookup("Nope")]);
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("concurrent verdict checks share one JWKS read", async () => {
    const key = newKey();
    const f = vi.fn(async () => jsonResponse(200, { keys: [key.jwk] }));
    const vv = new VerdictVerifier({ avgUrl: AVG_URL, issuer: AVG_URL, audience: AUDIENCE, serviceDid: SERVICE_DID, jwksCacheSec: 300, timeoutMs: 1000 }, { fetch: f as never });
    const jws = signVerdict(key, verdictPayload());
    await Promise.all([1, 2, 3].map(() => vv.verify(jws, { challengeId: "ch-1", actionId: null, tier: 0 })));
    expect(f).toHaveBeenCalledTimes(1);
  });
});

describe("concurrent use", () => {
  it("one Tier 3 token used twice at once lets exactly one call through", async () => {
    const { w, v } = setup();
    w.verdict = { policyTerms: terms("PlaceOrder", "/v1/orders", { policy: goodValues }) };
    const amount = { value: "10.00", currency: "MYR" };
    const id = await challengeId(v, { tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID }, amount });
    const pr = proofResponseHeader(id, tokenOf(await v.handleProof(proofBody(id))));
    const call = () => v.handleCall({ tool: "PlaceOrder", headers: { "x401-action-id": ACTION_ID, "proof-response": pr }, amount });
    const results = await Promise.all([call(), call(), call()]);
    expect(results.filter((r) => r.allowed)).toHaveLength(1);
  });

  it("one Tier 0 action id used twice at once runs once", async () => {
    const { v } = setup();
    const id = await challengeId(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const pr = proofResponseHeader(id, tokenOf(await v.handleProof(proofBody(id))));
    const call = () => v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": pr } });
    const results = await Promise.all([call(), call()]);
    expect(results.filter((r) => r.allowed)).toHaveLength(1);
  });
});
