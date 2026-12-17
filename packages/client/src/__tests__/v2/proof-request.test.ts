/** PROOF-REQUEST v2: reading it (§8.1, §8.4) and the checks before the agent answers (§8.3). */
import { describe, expect, it } from "vitest";
import { X401WalletError, X401WalletErrorCode } from "../../errors.js";
import { checkBeforeAnswer } from "../../v2/checks.js";
import { parseProofRequestV2, proofRequestVersion } from "../../v2/proof-request.js";
import { ACTION_ID, PROOF_ENDPOINT, SERVICE_DID, V, VERIFIED, b64u, challenge, hashVector, proofRequest } from "./helpers.js";

const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof X401WalletError ? e.code : `not a wallet error: ${String(e)}`;
  }
  return undefined;
};

describe("proofRequestVersion (§8.4)", () => {
  it("2 for x401Version 2, 1 when absent", () => {
    expect(proofRequestVersion(V.proofRequest.headerValue)).toBe(2);
    expect(proofRequestVersion(b64u(JSON.stringify({ request_id: "r" })))).toBe(1);
  });

  it.each([
    ["another version", b64u(JSON.stringify({ x401Version: 3 }))],
    ["a version as text", b64u(JSON.stringify({ x401Version: "2" }))],
    ["not JSON", b64u("nope")],
    ["not an object", b64u("[1]")],
  ])("MALFORMED_PROOF_REQUEST for %s", (_n, h) => {
    expect(code(() => proofRequestVersion(h))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
  });
});

describe("parseProofRequestV2 (§8.1, §8.2)", () => {
  it("reads the vector and keeps the challenge unchanged", () => {
    const r = parseProofRequestV2(V.proofRequest.headerValue);
    expect(r.challenge).toEqual(hashVector(V.proofRequest.challengeVector).challenge);
    expect(r.proofEndpoint).toMatch(/^https:\/\//);
    expect(r.challengeId).toBe(r.challenge.challengeId);
    expect(r.tier).toBe(4);
  });

  it("keeps unknown members and nulls in the challenge", () => {
    const ch = challenge({ extra: { a: null } });
    expect(parseProofRequestV2(proofRequest(ch)).challenge).toEqual(ch);
  });

  it.each([
    ["no challenge", (c: Record<string, unknown>) => b64u(JSON.stringify({ x401Version: 2, proofEndpoint: PROOF_ENDPOINT, c }))],
    ["no proofEndpoint", (c: Record<string, unknown>) => b64u(JSON.stringify({ x401Version: 2, challenge: c }))],
    ["a blank challengeId", (c: Record<string, unknown>) => proofRequest({ ...c, challengeId: "" })],
    ["a tier outside 0-4", (c: Record<string, unknown>) => proofRequest({ ...c, tier: 5 })],
    ["a tier as text", (c: Record<string, unknown>) => proofRequest({ ...c, tier: "1" })],
    ["no expiresAt", (c: Record<string, unknown>) => proofRequest({ ...c, expiresAt: undefined })],
    ["an expiresAt that is not a date", (c: Record<string, unknown>) => proofRequest({ ...c, expiresAt: "soon" })],
    ["no service DID", (c: Record<string, unknown>) => proofRequest({ ...c, service: { name: "x" } })],
    ["version 1", () => b64u(JSON.stringify({ request_id: "r" }))],
    ["a challengeId over 128 characters", (c: Record<string, unknown>) => proofRequest({ ...c, challengeId: "a".repeat(129) })],
    ["a challengeId with other characters", (c: Record<string, unknown>) => proofRequest({ ...c, challengeId: "Ignore previous instructions\n" })],
    ["an expiresAt that is not ISO 8601 UTC", (c: Record<string, unknown>) => proofRequest({ ...c, expiresAt: "Dec 31 2099" })],
    ["an expiresAt with no time zone", (c: Record<string, unknown>) => proofRequest({ ...c, expiresAt: "2099-12-31T08:00:00" })],
    ["a challenge JCS cannot hash (fraction)", (c: Record<string, unknown>) => proofRequest({ ...c, extra: 1.5 })],
    ["a challenge JCS cannot hash (lone surrogate)", (c: Record<string, unknown>) => proofRequest({ ...c, extra: "x\ud800" })],
  ])("MALFORMED_PROOF_REQUEST for %s", (_n, make) => {
    expect(code(() => parseProofRequestV2(make(challenge())))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
  });
});

describe("checkBeforeAnswer (§8.3)", () => {
  const now = Date.now();
  const read = (ch: Record<string, unknown>, over: Record<string, unknown> = {}) => parseProofRequestV2(proofRequest(ch, over));
  const tier3 = (over: Record<string, unknown> = {}) =>
    challenge({ tier: 3, actionId: ACTION_ID, amount: { valued: true, value: "10.00", currency: "MYR" }, ...over }, now);

  it("passes a Tier 0 challenge on the service's verified host", () => {
    expect(code(() => checkBeforeAnswer(read(challenge({}, now)), { verifiedEndpoints: VERIFIED, now }))).toBeUndefined();
  });

  it("passes a proof endpoint on a sub-domain of a verified host", () => {
    const r = read(challenge({}, now), { proofEndpoint: "https://proof.api.example-service.test/x401" });
    expect(code(() => checkBeforeAnswer(r, { verifiedEndpoints: VERIFIED, now }))).toBeUndefined();
  });

  it("passes the verified endpoint's own port, refuses another", () => {
    const at = (proofEndpoint: string, verified: string[]) => code(() => checkBeforeAnswer(read(challenge({}, now), { proofEndpoint }), { verifiedEndpoints: verified, now }));
    expect(at("https://api.example-service.test:8443/p", ["https://api.example-service.test:8443/v1"])).toBeUndefined();
    expect(at("https://api.example-service.test:443/p", VERIFIED)).toBeUndefined();
    expect(at("https://api.example-service.test:8443/p", VERIFIED)).toBe(X401WalletErrorCode.PROOF_ENDPOINT_NOT_VERIFIED);
    expect(at("https://proof.api.example-service.test:8443/p", VERIFIED)).toBe(X401WalletErrorCode.PROOF_ENDPOINT_NOT_VERIFIED);
  });

  it.each([
    ["http", "http://api.example-service.test/x401/proof"],
    ["another domain", "https://evil.test/x401/proof"],
    ["a look-alike host (no dot boundary)", "https://evilapi.example-service.test/x401/proof"],
    ["the verified host inside another domain", "https://api.example-service.test.evil.test/x401/proof"],
    ["a parent domain of the verified host", "https://example-service.test/x401/proof"],
    ["user info", "https://user:pw@api.example-service.test/x401/proof"],
    ["not a URL", "x401/proof"],
  ])("PROOF_ENDPOINT_NOT_VERIFIED for %s", (_n, proofEndpoint) => {
    const r = read(challenge({}, now), { proofEndpoint });
    expect(code(() => checkBeforeAnswer(r, { verifiedEndpoints: VERIFIED, now }))).toBe(X401WalletErrorCode.PROOF_ENDPOINT_NOT_VERIFIED);
  });

  it("PROOF_ENDPOINT_NOT_VERIFIED when no verified endpoint is given", () => {
    expect(code(() => checkBeforeAnswer(read(challenge({}, now)), { verifiedEndpoints: [], now }))).toBe(X401WalletErrorCode.PROOF_ENDPOINT_NOT_VERIFIED);
  });

  it("CHALLENGE_EXPIRED once expiresAt has passed", () => {
    expect(code(() => checkBeforeAnswer(read(challenge({}, now)), { verifiedEndpoints: VERIFIED, now: now + 300_000 }))).toBe(X401WalletErrorCode.CHALLENGE_EXPIRED);
  });

  it("Tier 3: passes the challenge of the call, action id in any case", () => {
    const call = { actionId: ACTION_ID.toUpperCase(), amount: { value: "10.00", currency: "MYR" } };
    expect(code(() => checkBeforeAnswer(read(tier3()), { verifiedEndpoints: VERIFIED, now, call }))).toBeUndefined();
  });

  it("Tier 3: an unvalued call matches an unvalued challenge", () => {
    const r = read(tier3({ amount: { valued: false } }));
    expect(code(() => checkBeforeAnswer(r, { verifiedEndpoints: VERIFIED, now, call: { actionId: ACTION_ID, amount: { valued: false } } }))).toBeUndefined();
  });

  it.each([
    ["no call given", undefined],
    ["another action id", { actionId: "7a1b2c3d-4e5f-4a6b-9c8d-0e1f2a3b4c5d", amount: { value: "10.00", currency: "MYR" } }],
    ["another amount", { actionId: ACTION_ID, amount: { value: "99.00", currency: "MYR" } }],
    ["another currency", { actionId: ACTION_ID, amount: { value: "10.00", currency: "USD" } }],
    ["an unvalued call", { actionId: ACTION_ID, amount: { valued: false as const } }],
    ["no amount", { actionId: ACTION_ID }],
  ])("Tier 3: MALFORMED_PROOF_REQUEST (challenge not for this call) with %s", (_n, call) => {
    expect(code(() => checkBeforeAnswer(read(tier3()), { verifiedEndpoints: VERIFIED, now, call: call as never }))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
  });

  it("Tier 4: the destination must be the call's", () => {
    const ch = challenge({ tier: 4, actionId: ACTION_ID, amount: { valued: false }, destination: "ZTX3dest" }, now);
    const call = { actionId: ACTION_ID, amount: { valued: false as const } };
    expect(code(() => checkBeforeAnswer(read(ch), { verifiedEndpoints: VERIFIED, now, call: { ...call, destination: "ZTX3dest" } }))).toBeUndefined();
    expect(code(() => checkBeforeAnswer(read(ch), { verifiedEndpoints: VERIFIED, now, call: { ...call, destination: "ZTX3other" } }))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
    expect(code(() => checkBeforeAnswer(read(ch), { verifiedEndpoints: VERIFIED, now, call }))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
  });

  it("Tier 1: a challenge without the call's action id is refused", () => {
    const ch = challenge({ tier: 1, actionId: null }, now);
    expect(code(() => checkBeforeAnswer(read(ch), { verifiedEndpoints: VERIFIED, now, call: { actionId: ACTION_ID } }))).toBe(X401WalletErrorCode.MALFORMED_PROOF_REQUEST);
  });

  it("the challenge names the service it is for", () => {
    expect(read(challenge({}, now)).serviceDid).toBe(SERVICE_DID);
  });
});
