import { describe, expect, it } from "vitest";
import { decodeProofResponseV2, encodeProofRequestV2 } from "../../v2/headers.js";
import { errorReply, X401V2Error, X401V2ErrorCode, statusOf } from "../../v2/errors.js";
import { decodeHeader } from "./helpers.js";

describe("PROOF-REQUEST v2", () => {
  it("encodes {x401Version, challenge, proofEndpoint} as base64url without padding, and the same object as the body", () => {
    const challenge = { challengeId: "c1", tier: 0, actionId: null, amount: null };
    const r = encodeProofRequestV2(challenge, "https://svc.test/x401/proof");
    expect(r.header).not.toMatch(/[=+/]/);
    expect(decodeHeader(r.header)).toEqual({ x401Version: 2, challenge, proofEndpoint: "https://svc.test/x401/proof" });
    expect(r.body).toEqual({ x401Version: 2, challenge, proofEndpoint: "https://svc.test/x401/proof" });
  });

  it("keeps the challenge unchanged, nulls included", () => {
    const challenge = { b: null, a: { z: 1, y: [null] } };
    expect((encodeProofRequestV2(challenge, "https://s.test/p").body as { challenge: unknown }).challenge).toBe(challenge);
  });
});

describe("PROOF-RESPONSE v2", () => {
  const enc = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString("base64url");

  it("decodes a valid header", () => {
    expect(decodeProofResponseV2(enc({ x401Version: 2, challengeId: "c1", proofToken: "pt_abc" }))).toEqual({
      challengeId: "c1",
      proofToken: "pt_abc",
    });
  });

  it.each([
    ["not base64 JSON", "%%%"],
    ["a v1 response", enc({ presentationId: "p", status: "VERIFIED" })],
    ["version 3", enc({ x401Version: 3, challengeId: "c", proofToken: "t" })],
    ["no token", enc({ x401Version: 2, challengeId: "c" })],
    ["blank challenge id", enc({ x401Version: 2, challengeId: "", proofToken: "t" })],
    ["a token over 512 characters", enc({ x401Version: 2, challengeId: "c", proofToken: "t".repeat(513) })],
    ["a token with a space", enc({ x401Version: 2, challengeId: "c", proofToken: "a b" })],
    ["an array", enc([1])],
  ])("refuses %s as MALFORMED_PROOF_RESPONSE", (_n, value) => {
    try {
      decodeProofResponseV2(value);
      expect.unreachable();
    } catch (e) {
      expect((e as X401V2Error).code).toBe(X401V2ErrorCode.MALFORMED_PROOF_RESPONSE);
    }
  });
});

describe("v2 errors", () => {
  it("maps every code to its status", () => {
    expect(statusOf(X401V2ErrorCode.TOOL_NOT_LISTED)).toBe(403);
    expect(statusOf(X401V2ErrorCode.ACTION_ID_MISSING)).toBe(400);
    expect(statusOf(X401V2ErrorCode.ACTION_ID_REUSED)).toBe(409);
    expect(statusOf(X401V2ErrorCode.REGISTRY_UNAVAILABLE)).toBe(503);
    expect(statusOf(X401V2ErrorCode.AVG_UNAVAILABLE)).toBe(503);
    expect(statusOf(X401V2ErrorCode.CHALLENGE_CREATE_FAILED)).toBe(502);
    expect(statusOf(X401V2ErrorCode.MALFORMED_PROOF_RESPONSE)).toBe(400);
    expect(statusOf(X401V2ErrorCode.PROOF_TOKEN_INVALID)).toBe(401);
    expect(statusOf(X401V2ErrorCode.INVALID_REQUEST)).toBe(400);
    expect(statusOf(X401V2ErrorCode.PROOF_REQUEST_NOT_FOUND)).toBe(404);
    expect(statusOf(X401V2ErrorCode.PROOF_REQUEST_EXPIRED)).toBe(410);
    expect(statusOf(X401V2ErrorCode.PROOF_REQUEST_ALREADY_USED)).toBe(422);
    expect(statusOf(X401V2ErrorCode.CHALLENGE_MISMATCH)).toBe(400);
    expect(statusOf(X401V2ErrorCode.PROOF_INVALID)).toBe(400);
    expect(statusOf(X401V2ErrorCode.VERIFIER_UNAVAILABLE)).toBe(503);
    expect(statusOf(X401V2ErrorCode.VERDICT_INVALID)).toBe(502);
    expect(statusOf(X401V2ErrorCode.POLICY_BLOCKED)).toBe(403);
    expect(statusOf(X401V2ErrorCode.POLICY_LIMIT_EXCEEDED)).toBe(403);
    expect(statusOf("UNTRUSTED_ISSUER")).toBe(403);
  });

  it("renders the reply body with only the fields that are set, and Retry-After on 503", () => {
    const e = new X401V2Error(X401V2ErrorCode.VERIFIER_UNAVAILABLE, "busy", { challengeId: "c1", retryAfterSec: 7 });
    expect(errorReply(e)).toEqual({
      status: 503,
      headers: { "Retry-After": "7" },
      body: { x401Version: 2, code: "VERIFIER_UNAVAILABLE", message: "busy", challengeId: "c1", retryAfterSec: 7 },
    });
    const d = new X401V2Error("MISSING_CLAIMS", "missing", { missingClaims: ["ownerName"] });
    expect(errorReply(d).body).toEqual({ x401Version: 2, code: "MISSING_CLAIMS", message: "missing", missingClaims: ["ownerName"] });
    const p = new X401V2Error(X401V2ErrorCode.POLICY_BLOCKED, "no", { detail: "TOOL_NOT_ENABLED" });
    expect(errorReply(p)).toEqual({ status: 403, headers: {}, body: { x401Version: 2, code: "POLICY_BLOCKED", message: "no", detail: "TOOL_NOT_ENABLED" } });
  });

  it("is an Error with the code as default message", () => {
    const e = new X401V2Error(X401V2ErrorCode.TOOL_NOT_LISTED);
    expect(e).toBeInstanceOf(Error);
    expect(e.message).toBe("TOOL_NOT_LISTED");
    expect(e.status).toBe(403);
  });
});
