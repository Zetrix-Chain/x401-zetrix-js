import { describe, expect, it, vi } from "vitest";
import { X401ServiceVerifier, type CallResult, type HttpReply } from "../../v2/service-verifier.js";
import {
  ACTION_ID,
  ACTION_ID_2,
  AGENT_DID,
  AVG_URL,
  baseConfig,
  decodeHeader,
  fakeWorld,
  goodValues,
  jsonResponse,
  OWNER_DID,
  PROOF_ENDPOINT,
  proofBody,
  proofResponseHeader,
  signVerdict,
  verdictPayload,
  type FakeWorld,
} from "./helpers.js";

function setup(opts: Record<string, unknown> = {}, cfg: Record<string, unknown> = {}) {
  const w = fakeWorld();
  let now = Date.now();
  const v = new X401ServiceVerifier({ ...baseConfig, ...cfg } as never, { fetch: w.fetch as typeof fetch, now: () => now, ...opts });
  return { w, v, tick: (ms: number) => (now += ms) };
}

const avgCalls = (w: FakeWorld, path: string) => w.calls.filter((c) => c.url === `${AVG_URL}${path}`);
const bodyOf = (c: { init?: RequestInit }) => JSON.parse(String(c.init?.body)) as Record<string, unknown>;
const headersOf = (c: { init?: RequestInit }) => c.init?.headers as Record<string, string>;

function reply(r: CallResult): HttpReply {
  if (r.allowed) throw new Error("expected a reply, got allowed");
  return r.reply;
}

/** Call a tool with no proof, answer the challenge, and return the challenge and the proof reply. */
async function prove(v: X401ServiceVerifier, call: Parameters<X401ServiceVerifier["handleCall"]>[0]) {
  const first = reply(await v.handleCall(call));
  expect(first.status).toBe(401);
  const pr = decodeHeader(first.headers["PROOF-REQUEST"] as string) as { challenge: { challengeId: string } };
  const proof = await v.handleProof(proofBody(pr.challenge.challengeId));
  return { challenge: pr.challenge, proof };
}

const tokenOf = (r: HttpReply) => (r.body as { proofToken: string }).proofToken;

describe("X401ServiceVerifier: tool call without a proof", () => {
  it("refuses a tool that is not on the card, without asking AVG", async () => {
    const { w, v } = setup();
    const r = reply(await v.handleCall({ tool: "Nope", headers: { "x401-action-id": ACTION_ID } }));
    expect(r.status).toBe(403);
    expect(r.body).toMatchObject({ x401Version: 2, code: "TOOL_NOT_LISTED" });
    expect(avgCalls(w, "/v1/challenge")).toHaveLength(0);
  });

  it("refuses a recovery tool as not listed", async () => {
    const { v } = setup();
    expect(reply(await v.handleCall({ tool: "ResetOwner", headers: { "x401-action-id": ACTION_ID } })).body).toMatchObject({ code: "TOOL_NOT_LISTED" });
  });

  it("fails closed when the Registry cannot be read", async () => {
    const { w, v } = setup();
    w.cardStatus = 500;
    const r = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } }));
    expect(r.status).toBe(503);
    expect(r.body).toMatchObject({ code: "REGISTRY_UNAVAILABLE" });
  });

  it.each([
    ["no action id", {}],
    ["a blank action id", { "x401-action-id": "" }],
    ["an action id that is not a UUID", { "x401-action-id": "abc" }],
  ])("refuses %s with ACTION_ID_MISSING", async (_n, headers) => {
    const { v } = setup();
    const r = reply(await v.handleCall({ tool: "GetPrices", headers }));
    expect(r.status).toBe(400);
    expect(r.body).toMatchObject({ code: "ACTION_ID_MISSING" });
  });

  it("Tier 0: asks AVG for a challenge without an action id and answers 401 with PROOF-REQUEST v2", async () => {
    const { w, v } = setup();
    const r = reply(await v.handleCall({ tool: "GetPrices", headers: { "X401-Action-Id": [ACTION_ID] } }));
    expect(r.status).toBe(401);
    const call = avgCalls(w, "/v1/challenge")[0]!;
    expect(bodyOf(call)).toEqual({ tier: 0 });
    expect(headersOf(call).authorization).toBe("Bearer avg_test_key_placeholder");
    const header = decodeHeader(r.headers["PROOF-REQUEST"] as string);
    expect(header).toEqual(r.body);
    expect(header.x401Version).toBe(2);
    expect(header.proofEndpoint).toBe(PROOF_ENDPOINT);
    expect(header.challenge).toEqual(w.challenges.values().next().value);
  });

  it("Tier 3: sends the action id, the amount, the claims and the service reference, never a destination", async () => {
    const { w, v } = setup();
    await v.handleCall({
      tool: "PlaceOrder",
      headers: { "x401-action-id": ACTION_ID },
      amount: { value: "125.50", currency: "MYR" },
      destination: "acct-1",
      claims: ["ownerName"],
      serviceReference: "order-1",
    });
    expect(bodyOf(avgCalls(w, "/v1/challenge")[0]!)).toEqual({
      tier: 3,
      actionId: ACTION_ID,
      amount: { value: "125.50", currency: "MYR" },
      claims: ["ownerName"],
      serviceReference: "order-1",
    });
  });

  it("Tier 4: sends the amount and the destination; Tier 1 sends neither", async () => {
    const { w, v } = setup();
    await v.handleCall({ tool: "Withdraw", headers: { "x401-action-id": ACTION_ID }, amount: { valued: false }, destination: "acct-1" });
    expect(bodyOf(avgCalls(w, "/v1/challenge")[0]!)).toEqual({ tier: 4, actionId: ACTION_ID, amount: { valued: false }, destination: "acct-1" });
    await v.handleCall({ tool: "GetBalance", headers: { "x401-action-id": ACTION_ID_2 }, amount: { valued: false }, destination: "x" });
    expect(bodyOf(avgCalls(w, "/v1/challenge")[1]!)).toEqual({ tier: 1, actionId: ACTION_ID_2 });
  });

  it("Local AVG: sends no API key", async () => {
    const { avgApiKey: _k, ...local } = baseConfig;
    const w = fakeWorld();
    const v = new X401ServiceVerifier(local, { fetch: w.fetch as typeof fetch });
    await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(headersOf(avgCalls(w, "/v1/challenge")[0]!).authorization).toBeUndefined();
  });

  it.each([
    ["503 with Retry-After", () => jsonResponse(503, { code: "TIER_POLICY_UNAVAILABLE" }, { "retry-after": "30" }), 503, "AVG_UNAVAILABLE", 30],
    ["429", () => jsonResponse(429, { code: "RATE_LIMITED" }, { "retry-after": "5" }), 503, "AVG_UNAVAILABLE", 5],
    ["a network error", () => { throw new TypeError("down"); }, 503, "AVG_UNAVAILABLE", undefined],
    ["400", () => jsonResponse(400, { code: "CLAIMS_NOT_ALLOWED" }), 502, "CHALLENGE_CREATE_FAILED", undefined],
    ["403", () => jsonResponse(403, { code: "SERVICE_SUSPENDED" }), 502, "CHALLENGE_CREATE_FAILED", undefined],
    ["a 201 with no challenge id", () => jsonResponse(201, { tier: 0 }), 502, "CHALLENGE_CREATE_FAILED", undefined],
    ["a 201 that is not JSON", () => new Response("x", { status: 201 }), 502, "CHALLENGE_CREATE_FAILED", undefined],
  ])("maps an AVG challenge failure (%s)", async (_n, make, status, code, retry) => {
    const { w, v } = setup();
    w.challengeReply = make as () => Response;
    const r = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } }));
    expect(r.status).toBe(status);
    expect(r.body).toMatchObject({ code });
    expect((r.body as { retryAfterSec?: number }).retryAfterSec).toBe(retry);
  });
});

describe("X401ServiceVerifier: proof endpoint", () => {
  it.each([
    ["null", null],
    ["a list", []],
    ["no challengeId", { presentation: {}, proof: "p", holderPublicKey: "k" }],
    ["a presentation that is a number", { challengeId: "c", presentation: 1, proof: "p", holderPublicKey: "k" }],
    ["no proof", { challengeId: "c", presentation: {}, holderPublicKey: "k" }],
    ["no holder key", { challengeId: "c", presentation: "jwt", proof: "p" }],
  ])("refuses a body with %s as INVALID_REQUEST", async (_n, body) => {
    const { w, v } = setup();
    const r = await v.handleProof(body);
    expect(r.status).toBe(400);
    expect(r.body).toMatchObject({ code: "INVALID_REQUEST" });
    expect(avgCalls(w, "/v1/verify")).toHaveLength(0);
  });

  it("refuses a challenge it did not issue, without asking AVG", async () => {
    const { w, v } = setup();
    const r = await v.handleProof(proofBody("not-mine"));
    expect(r.status).toBe(404);
    expect(r.body).toMatchObject({ code: "PROOF_REQUEST_NOT_FOUND", challengeId: "not-mine" });
    expect(avgCalls(w, "/v1/verify")).toHaveLength(0);
  });

  it("refuses a challenge after it expired", async () => {
    const { v, tick } = setup();
    const first = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } }));
    const id = (first.body as { challenge: { challengeId: string } }).challenge.challengeId;
    // the fake AVG stamps expiresAt with the real clock; leave a margin so a slow run does not matter
    tick(310_000);
    expect((await v.handleProof(proofBody(id))).status).toBe(404);
  });

  it("forwards the four fields unchanged to AVG /v1/verify with the API key", async () => {
    const { w, v } = setup();
    const { challenge } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const call = avgCalls(w, "/v1/verify")[0]!;
    expect(bodyOf(call)).toEqual(proofBody(challenge.challengeId));
    expect(headersOf(call).authorization).toBe("Bearer avg_test_key_placeholder");
  });

  it("DENY: answers 403 with AVG's reason and missingClaims, and closes the challenge", async () => {
    const { w, v } = setup();
    w.verdict = { decision: "DENY", reason: "MISSING_CLAIMS", missingClaims: ["ownerName"], agentDid: undefined };
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(403);
    expect(proof.body).toEqual({
      x401Version: 2,
      code: "MISSING_CLAIMS",
      message: expect.any(String),
      challengeId: challenge.challengeId,
      missingClaims: ["ownerName"],
    });
    expect((await v.handleProof(proofBody(challenge.challengeId))).status).toBe(404);
  });

  it("a proof that does not answer the challenge keeps it open", async () => {
    const { w, v } = setup();
    w.verifyReply = () => jsonResponse(400, { code: "CHALLENGE_MISMATCH", message: "x" });
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(400);
    expect(proof.body).toMatchObject({ code: "CHALLENGE_MISMATCH", challengeId: challenge.challengeId });
    w.verifyReply = undefined;
    expect((await v.handleProof(proofBody(challenge.challengeId))).status).toBe(200);
  });

  it.each([
    ["PROOF_INVALID", () => jsonResponse(400, { code: "PROOF_INVALID" }), 400, "PROOF_INVALID", true],
    ["another 400", () => jsonResponse(400, { code: "BAD_BODY" }), 400, "INVALID_REQUEST", true],
    ["404", () => jsonResponse(404, { code: "PROOF_REQUEST_NOT_FOUND" }), 404, "PROOF_REQUEST_NOT_FOUND", false],
    ["410", () => jsonResponse(410, { code: "PROOF_REQUEST_EXPIRED" }), 410, "PROOF_REQUEST_EXPIRED", false],
    ["422", () => jsonResponse(422, { code: "PROOF_REQUEST_ALREADY_USED" }), 422, "PROOF_REQUEST_ALREADY_USED", false],
    ["503 VERIFIER_UNAVAILABLE", () => jsonResponse(503, { code: "VERIFIER_UNAVAILABLE" }, { "retry-after": "12" }), 503, "VERIFIER_UNAVAILABLE", true],
    ["503 VERDICT_SIGNING_UNAVAILABLE", () => jsonResponse(503, { code: "VERDICT_SIGNING_UNAVAILABLE" }), 503, "AVG_UNAVAILABLE", true],
    ["401", () => jsonResponse(401, { code: "INVALID_API_KEY" }), 503, "AVG_UNAVAILABLE", true],
    ["a network error", () => { throw new TypeError("down"); }, 503, "AVG_UNAVAILABLE", true],
    ["a 200 that is not JSON", () => new Response("x", { status: 200 }), 502, "VERDICT_INVALID", false],
    ["a 200 with no verdict", () => jsonResponse(200, { decision: "ALLOW" }), 502, "VERDICT_INVALID", false],
  ])("maps AVG %s", async (_n, make, status, code, keepsOpen) => {
    const { w, v } = setup();
    w.verifyReply = make as () => Response;
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(status);
    expect(proof.body).toMatchObject({ code });
    if (code === "VERIFIER_UNAVAILABLE") {
      expect(proof.headers["Retry-After"]).toBe("12");
      expect(proof.body).toMatchObject({ retryAfterSec: 12 });
    }
    w.verifyReply = undefined;
    expect((await v.handleProof(proofBody(challenge.challengeId))).status).toBe(keepsOpen ? 200 : 404);
  });

  it("refuses a verdict that does not check out", async () => {
    const { w, v } = setup();
    w.verifyReply = () => jsonResponse(200, { verdict: signVerdict(w.key, verdictPayload({ aud: "svc_other" })) });
    const { proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(502);
    expect(proof.body).toMatchObject({ code: "VERDICT_INVALID" });
  });
});

describe("X401ServiceVerifier: Tier 0 proof token", () => {
  it("issues a reusable token for 900 s that lets Tier 0 calls through, each action id once", async () => {
    const onAction = vi.fn();
    const { v, tick } = setup({ onAction });
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(200);
    expect(proof.body).toEqual({ x401Version: 2, challengeId: challenge.challengeId, proofToken: expect.stringMatching(/^[\x21-\x7e]{1,512}$/), expiresIn: 900 });
    const pr = proofResponseHeader(challenge.challengeId, tokenOf(proof));

    const ok = await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": pr } });
    expect(ok).toEqual({
      allowed: true,
      agent: expect.objectContaining({ agentDid: AGENT_DID, ownerDid: OWNER_DID, tier: 0, tool: "GetPrices", actionId: ACTION_ID, challengeId: challenge.challengeId, credentialLevel: "verified" }),
    });
    expect(onAction).toHaveBeenCalledWith(expect.objectContaining({ agentDid: AGENT_DID, ownerDid: OWNER_DID, tool: "GetPrices", actionId: ACTION_ID, challengeId: challenge.challengeId }));

    expect((await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID_2, "proof-response": pr } })).allowed).toBe(true);

    const again = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": pr } }));
    expect(again.status).toBe(409);
    expect(again.body).toMatchObject({ code: "ACTION_ID_REUSED" });

    tick(900_001);
    const late = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": "11111111-2222-4333-8444-555555555555", "proof-response": pr } }));
    expect(late.status).toBe(401);
    expect(late.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it("honours the service's Tier 0 lifetime", async () => {
    const { v } = setup({}, { tier0TokenTtlSec: 300 });
    const { proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.body).toMatchObject({ expiresIn: 300 });
  });

  it("never lets a Tier 0 token through a Tier 1 to 4 tool", async () => {
    const { v } = setup();
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const r = reply(await v.handleCall({ tool: "GetBalance", headers: { "x401-action-id": ACTION_ID_2, "proof-response": proofResponseHeader(challenge.challengeId, tokenOf(proof)) } }));
    expect(r.status).toBe(401);
    expect(r.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it("refuses a token named with another challenge, an unknown token, and a malformed PROOF-RESPONSE", async () => {
    const { v } = setup();
    const { proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    const wrongId = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": proofResponseHeader("other", tokenOf(proof)) } }));
    expect(wrongId.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
    const unknown = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": proofResponseHeader("c", "pt_nope") } }));
    expect(unknown.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
    const bad = reply(await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": "%%%" } }));
    expect(bad.status).toBe(400);
    expect(bad.body).toMatchObject({ code: "MALFORMED_PROOF_RESPONSE" });
  });

  it("a throwing action hook never changes the answer", async () => {
    const { v } = setup({ onAction: () => { throw new Error("log down"); } });
    const { challenge, proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect((await v.handleCall({ tool: "GetPrices", headers: { "x401-action-id": ACTION_ID, "proof-response": proofResponseHeader(challenge.challengeId, tokenOf(proof)) } })).allowed).toBe(true);
  });
});

describe("X401ServiceVerifier: Tier 1 to 4 proof token", () => {
  const policyTerms = (over: Record<string, unknown> = {}) =>
    JSON.stringify([{ tool: "PlaceOrder", endpoint: "/v1/orders", enable: true, policy: { ...goodValues }, ...over }]);
  const order = (actionId = ACTION_ID, amount: { value: string; currency: string } = { value: "10.00", currency: "MYR" }, extra: Record<string, string> = {}) => ({
    tool: "PlaceOrder",
    headers: { "x401-action-id": actionId, ...extra },
    amount,
  });

  it("issues a single-use 120 s token bound to the call, and returns the owner's settings", async () => {
    const onAction = vi.fn();
    const { w, v } = setup({ onAction });
    w.verdict = { policyTerms: policyTerms(), serviceVersion: "1.0.0" };
    const { challenge, proof } = await prove(v, order());
    expect(proof.status).toBe(200);
    expect(proof.body).toMatchObject({ expiresIn: 120 });
    const pr = proofResponseHeader(challenge.challengeId, tokenOf(proof));

    const ok = await v.handleCall(order(ACTION_ID, { value: "10.00", currency: "MYR" }, { "proof-response": pr }));
    expect(ok).toEqual({
      allowed: true,
      agent: expect.objectContaining({ agentDid: AGENT_DID, tier: 3, tool: "PlaceOrder", actionId: ACTION_ID, policy: goodValues, serviceVersion: "1.0.0" }),
    });
    expect(onAction).toHaveBeenCalledTimes(1);

    const reuse = reply(await v.handleCall(order(ACTION_ID, { value: "10.00", currency: "MYR" }, { "proof-response": pr })));
    expect(reuse.status).toBe(401);
    expect(reuse.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it.each([
    ["another amount", (pr: string) => order(ACTION_ID, { value: "99.00", currency: "MYR" }, { "proof-response": pr })],
    ["another currency", (pr: string) => order(ACTION_ID, { value: "10.00", currency: "USD" }, { "proof-response": pr })],
    ["another action id", (pr: string) => order(ACTION_ID_2, { value: "10.00", currency: "MYR" }, { "proof-response": pr })],
    ["another tool", (pr: string) => ({ tool: "Withdraw", headers: { "x401-action-id": ACTION_ID, "proof-response": pr }, amount: { value: "10.00", currency: "MYR" } })],
  ])("refuses the token for %s", async (_n, make) => {
    const { w, v } = setup();
    w.verdict = { policyTerms: policyTerms() };
    const { challenge, proof } = await prove(v, order());
    const r = reply(await v.handleCall(make(proofResponseHeader(challenge.challengeId, tokenOf(proof)))));
    expect(r.status).toBe(401);
    expect(r.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it("Tier 4: the token is bound to the destination", async () => {
    const { w, v } = setup();
    w.verdict = { policyTerms: JSON.stringify([{ tool: "Withdraw", endpoint: "/v1/withdraw", enable: true }]) };
    const call = (dest: string, extra: Record<string, string> = {}) => ({ tool: "Withdraw", headers: { "x401-action-id": ACTION_ID, ...extra }, amount: { value: "5", currency: "MYR" }, destination: dest });
    const { challenge, proof } = await prove(v, call("acct-1"));
    const r = reply(await v.handleCall(call("acct-2", { "proof-response": proofResponseHeader(challenge.challengeId, tokenOf(proof)) })));
    expect(r.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it("expires after 120 s", async () => {
    const { w, v, tick } = setup();
    w.verdict = { policyTerms: policyTerms() };
    const { challenge, proof } = await prove(v, order());
    tick(120_001);
    const r = reply(await v.handleCall(order(ACTION_ID, undefined, { "proof-response": proofResponseHeader(challenge.challengeId, tokenOf(proof)) })));
    expect(r.body).toMatchObject({ code: "PROOF_TOKEN_INVALID" });
  });

  it("refuses an action id that already ran before asking AVG again", async () => {
    const { w, v } = setup();
    w.verdict = { policyTerms: policyTerms() };
    const { challenge, proof } = await prove(v, order());
    await v.handleCall(order(ACTION_ID, undefined, { "proof-response": proofResponseHeader(challenge.challengeId, tokenOf(proof)) }));
    const before = avgCalls(w, "/v1/challenge").length;
    const r = reply(await v.handleCall(order()));
    expect(r.status).toBe(409);
    expect(r.body).toMatchObject({ code: "ACTION_ID_REUSED" });
    expect(avgCalls(w, "/v1/challenge")).toHaveLength(before);
  });

  it.each([
    ["the tool is not enabled", { enable: false }, "TOOL_NOT_ENABLED"],
    ["a setting is missing", { policy: { dailyMax: 1 } }, "SETTING_MISSING"],
    ["a setting has the wrong type", { policy: { ...goodValues, dailyMax: "lots" } }, "SETTING_WRONG_TYPE"],
  ])("blocks with POLICY_BLOCKED when %s, and issues no token", async (_n, over, detail) => {
    const { w, v } = setup();
    w.verdict = { policyTerms: policyTerms(over) };
    const { challenge, proof } = await prove(v, order());
    expect(proof.status).toBe(403);
    expect(proof.body).toMatchObject({ x401Version: 2, code: "POLICY_BLOCKED", detail, challengeId: challenge.challengeId });
    expect(proof.body).not.toHaveProperty("proofToken");
  });

  it("asks the service's own policy hook and answers POLICY_LIMIT_EXCEEDED when it says no", async () => {
    const checkPolicy = vi.fn(async () => ({ ok: false as const, message: "Daily limit reached" }));
    const { w, v } = setup({ checkPolicy });
    w.verdict = { policyTerms: policyTerms() };
    const { proof } = await prove(v, order());
    expect(proof.status).toBe(403);
    expect(proof.body).toMatchObject({ code: "POLICY_LIMIT_EXCEEDED", message: "Daily limit reached" });
    expect(checkPolicy).toHaveBeenCalledWith(expect.objectContaining({ agentDid: AGENT_DID, ownerDid: OWNER_DID, tool: "PlaceOrder", tier: 3, actionId: ACTION_ID, policy: goodValues, amount: { value: "10.00", currency: "MYR" } }));
  });

  it("issues the token when the service's policy hook agrees", async () => {
    const { w, v } = setup({ checkPolicy: () => ({ ok: true }) });
    w.verdict = { policyTerms: policyTerms() };
    expect((await prove(v, order())).proof.status).toBe(200);
  });

  it("does not run the policy checks on Tier 0", async () => {
    const checkPolicy = vi.fn();
    const { v } = setup({ checkPolicy });
    expect((await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } })).proof.status).toBe(200);
    expect(checkPolicy).not.toHaveBeenCalled();
  });
});

describe("X401ServiceVerifier: custom stores", () => {
  it("uses the stores it is given", async () => {
    const w = fakeWorld();
    const tokens = { put: vi.fn(async () => {}), get: vi.fn(async () => undefined), take: vi.fn(async () => undefined) };
    const v = new X401ServiceVerifier(baseConfig, { fetch: w.fetch as typeof fetch, stores: { tokens } });
    const { proof } = await prove(v, { tool: "GetPrices", headers: { "x401-action-id": ACTION_ID } });
    expect(proof.status).toBe(200);
    expect(tokens.put).toHaveBeenCalledTimes(1);
  });
});
