import { describe, expect, it, vi } from "vitest";
import { VerdictVerifier } from "../../v2/verdict.js";
import { AUDIENCE, AVG_URL, fakeWorld, jsonResponse, newKey, SERVICE_DID, signVerdict, verdictPayload } from "./helpers.js";

/** Change one character in the middle of the signature (the last one may only carry padding bits). */
const flipSignatureChar = (jws: string): string => {
  const at = jws.lastIndexOf(".") + 10;
  return `${jws.slice(0, at)}${jws[at] === "A" ? "B" : "A"}${jws.slice(at + 1)}`;
};

const cfg = { avgUrl: AVG_URL, issuer: AVG_URL, audience: AUDIENCE, serviceDid: SERVICE_DID, jwksCacheSec: 300, timeoutMs: 5000 };
const expectFor = { challengeId: "ch-1", actionId: null, tier: 0 };

function setup() {
  const w = fakeWorld();
  let now = Date.now();
  const v = new VerdictVerifier(cfg, { fetch: w.fetch as typeof fetch, now: () => now });
  return { w, v, tick: (ms: number) => (now += ms) };
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return "none";
  } catch (e) {
    return (e as { code: string }).code;
  }
}

describe("VerdictVerifier", () => {
  it("accepts a good ALLOW and returns the payload", async () => {
    const { w, v } = setup();
    const p = await v.verify(signVerdict(w.key, verdictPayload()), expectFor);
    expect(p.decision).toBe("ALLOW");
    expect(p.agentDid).toBeDefined();
  });

  it("accepts a DENY and an audience given as a list", async () => {
    const { w, v } = setup();
    const p = await v.verify(signVerdict(w.key, verdictPayload({ decision: "DENY", reason: "UNTRUSTED_ISSUER", aud: ["x", AUDIENCE] })), expectFor);
    expect(p.reason).toBe("UNTRUSTED_ISSUER");
  });

  it("caches the key set and fetches it again once for an unknown kid", async () => {
    const { w, v } = setup();
    await v.verify(signVerdict(w.key, verdictPayload()), expectFor);
    await v.verify(signVerdict(w.key, verdictPayload()), expectFor);
    const jwksCalls = () => w.calls.filter((c) => c.url.endsWith("/jwks.json")).length;
    expect(jwksCalls()).toBe(1);
    const k2 = newKey("k2");
    w.jwksKeys = () => [w.key.jwk, k2.jwk];
    await v.verify(signVerdict(k2, verdictPayload()), expectFor);
    expect(jwksCalls()).toBe(2);
  });

  it("refetches the key set after its cache time", async () => {
    const { w, v, tick } = setup();
    await v.verify(signVerdict(w.key, verdictPayload()), expectFor);
    tick(301_000);
    await v.verify(signVerdict(w.key, verdictPayload({ iat: Math.floor(Date.now() / 1000) + 301, exp: Math.floor(Date.now() / 1000) + 600 })), expectFor);
    expect(w.calls.filter((c) => c.url.endsWith("/jwks.json")).length).toBe(2);
  });

  it("refuses a kid that is still unknown after the refetch", async () => {
    const { w, v } = setup();
    expect(await code(v.verify(signVerdict(newKey("zz"), verdictPayload()), expectFor))).toBe("VERDICT_INVALID");
    expect(w.calls.filter((c) => c.url.endsWith("/jwks.json")).length).toBe(1);
  });

  it.each([
    ["a bad signature", (k: ReturnType<typeof newKey>) => flipSignatureChar(signVerdict(k, verdictPayload()))],
    ["a signature of the wrong length", (k: ReturnType<typeof newKey>) => `${signVerdict(k, verdictPayload()).split(".").slice(0, 2).join(".")}.AAAA`],
    ["two parts", () => "a.b"],
    ["a header that is not JSON", () => "e30x.e30.AAAA"],
    ["alg none", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload(), { alg: "none", typ: "avg-verdict+jwt", kid: k.kid })],
    ["alg EdDSA", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload(), { alg: "EdDSA", typ: "avg-verdict+jwt", kid: k.kid })],
    ["another typ", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload(), { alg: "ES256", typ: "JWT", kid: k.kid })],
    ["no kid", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload(), { alg: "ES256", typ: "avg-verdict+jwt" })],
    ["another issuer", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ iss: "https://evil.test" }))],
    ["another audience", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ aud: "svc_other" }))],
    ["an expired verdict", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ exp: Math.floor(Date.now() / 1000) - 1 }))],
    ["no exp", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ exp: undefined }))],
    ["another jti", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ jti: "ch-2" }))],
    ["another challengeId", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ challengeId: "ch-2" }))],
    ["another actionId", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ actionId: "a" }))],
    ["another tier", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ tier: 1 }))],
    ["another service", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ serviceDid: `did:zid:${"11".repeat(32)}` }))],
    ["an unknown decision", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ decision: "MAYBE" }))],
    ["an ALLOW with no agent", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ agentDid: undefined }))],
    ["a DENY with no reason", (k: ReturnType<typeof newKey>) => signVerdict(k, verdictPayload({ decision: "DENY", reason: "" }))],
  ])("refuses %s with VERDICT_INVALID", async (_n, make) => {
    const { w, v } = setup();
    expect(await code(v.verify(make(w.key), expectFor))).toBe("VERDICT_INVALID");
  });

  it("refuses a verdict signed by a key not in the set", async () => {
    const { w, v } = setup();
    const other = newKey(w.key.kid);
    expect(await code(v.verify(signVerdict(other, verdictPayload()), expectFor))).toBe("VERDICT_INVALID");
  });

  it("answers AVG_UNAVAILABLE when the key set cannot be read", async () => {
    const f = vi.fn(async () => jsonResponse(503, {}));
    const v = new VerdictVerifier(cfg, { fetch: f as unknown as typeof fetch });
    const w = fakeWorld();
    expect(await code(v.verify(signVerdict(w.key, verdictPayload()), expectFor))).toBe("AVG_UNAVAILABLE");
    const g = vi.fn(async () => { throw new TypeError("down"); });
    const v2 = new VerdictVerifier(cfg, { fetch: g as unknown as typeof fetch });
    expect(await code(v2.verify(signVerdict(w.key, verdictPayload()), expectFor))).toBe("AVG_UNAVAILABLE");
    const h = vi.fn(async () => jsonResponse(200, { keys: "x" }));
    const v3 = new VerdictVerifier(cfg, { fetch: h as unknown as typeof fetch });
    expect(await code(v3.verify(signVerdict(w.key, verdictPayload()), expectFor))).toBe("AVG_UNAVAILABLE");
  });

  it("skips keys in the set it cannot use", async () => {
    const { w, v } = setup();
    w.jwksKeys = () => [{ kty: "RSA", kid: "r" }, { kid: 5 }, { kty: "EC", crv: "P-256", kid: "bad", x: "x", y: "y" }, w.key.jwk];
    expect((await v.verify(signVerdict(w.key, verdictPayload()), expectFor)).decision).toBe("ALLOW");
  });
});
