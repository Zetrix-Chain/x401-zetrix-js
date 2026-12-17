/**
 * Test doubles for the x401 v2 service SDK: a fake AVG (challenge, verify, JWKS) and a fake Zetrix Registry
 * (agent card by did), with a real ES256 key so verdicts are signed and checked for real.
 */
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { vi } from "vitest";

export const AVG_URL = "https://avg.example.test";
export const REGISTRY_URL = "https://registry.example.test";
export const SERVICE_DID = `did:zid:${"ab".repeat(32)}`;
export const AGENT_DID = `did:zid:${"cd".repeat(32)}`;
export const OWNER_DID = `did:zid:${"ef".repeat(32)}`;
export const AUDIENCE = "svc_test_123";
export const PROOF_ENDPOINT = "https://api.example-service.test/x401/proof";

export const baseConfig = {
  avgUrl: AVG_URL,
  avgApiKey: "avg_test_key_placeholder",
  audience: AUDIENCE,
  serviceDid: SERVICE_DID,
  registryUrl: REGISTRY_URL,
  proofEndpoint: PROOF_ENDPOINT,
};

const b64u = (v: string | Buffer): string => Buffer.from(v).toString("base64url");

export interface TestKey {
  kid: string;
  privateKey: KeyObject;
  jwk: Record<string, unknown>;
}

export function newKey(kid = "k1"): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = { ...(publicKey.export({ format: "jwk" }) as Record<string, unknown>), kid, alg: "ES256", use: "sig" };
  return { kid, privateKey, jwk };
}

/** Sign a verdict like AVG does (ES256, r || s, typ avg-verdict+jwt). */
export function signVerdict(
  key: TestKey,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = { alg: "ES256", typ: "avg-verdict+jwt", kid: key.kid },
): string {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const sig = sign("sha256", Buffer.from(input), { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  return `${input}.${b64u(sig)}`;
}

export function verdictPayload(over: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: AVG_URL,
    aud: AUDIENCE,
    jti: "ch-1",
    iat: now,
    exp: now + 300,
    decision: "ALLOW",
    reason: "VERIFIED",
    credentialLevel: "verified",
    claims: { verifiedAgentCert: { agentName: "alpha-bot" } },
    challengeId: "ch-1",
    actionId: null,
    tier: 0,
    serviceDid: SERVICE_DID,
    agentDid: AGENT_DID,
    ownerDid: OWNER_DID,
    idIssuer: "mydigitalid",
    results: [{ type: "agentCert", status: "VALID" }],
    ...over,
  };
}

export const ownerSettings = {
  type: "object",
  properties: {
    dailyMax: { type: "number", description: "Most per day", "x-unit": "currency", "x-currency": "MYR" },
    confirmEach: { type: "boolean", description: "Ask every time" },
    channel: { type: "string", description: "Channel", enum: ["web", "app"] },
    markets: { type: "array", description: "Markets", items: { type: "string", enum: ["MY", "SG"] }, uniqueItems: true },
    note: { type: "string", description: "Note" },
    emails: { type: "array", description: "Emails", items: { type: "string", format: "email" }, maxItems: 2 },
    startDate: { type: "string", description: "Start", format: "date" },
  },
  required: ["dailyMax", "confirmEach", "channel", "markets", "note", "emails", "startDate"],
  additionalProperties: false,
};

export const goodValues = {
  dailyMax: 500,
  confirmEach: true,
  channel: "web",
  markets: ["MY"],
  note: "ok",
  emails: ["a@b.test"],
  startDate: "2026-12-01",
};

/** An agent card as the Registry serves it (only the parts the SDK reads, plus the required neighbours). */
export function card(policyOver: Record<string, unknown> = {}, zetrixOver: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "Example service",
    description: "An example service",
    zetrix: {
      entryType: "service",
      listingState: "Listed",
      didZid: { did: SERVICE_DID, address: "ZTX3example", publicKey: "b001", resolver: "https://resolver.test" },
      verifiedEndpoints: ["https://api.example-service.test/v1"],
      policy: {
        serviceVersion: "1.0.0",
        tier0: [{ tool: "GetPrices", endpoint: "/v1/prices", description: "Public prices" }],
        tier1: [{ tool: "GetBalance", endpoint: "/v1/balance", description: "Balance" }],
        tier2: [],
        tier3: [{ tool: "PlaceOrder", endpoint: "/v1/orders", description: "Place an order", ownerSettings }],
        tier4: [{ tool: "Withdraw", endpoint: "/v1/withdraw", description: "Withdraw" }],
        recovery: [{ tool: "ResetOwner", endpoint: "/v1/reset", description: "Owner reset" }],
        ...policyOver,
      },
      ...zetrixOver,
    },
  };
}

export function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

export interface FakeWorld {
  key: TestKey;
  /** Next verdict payload overrides, applied to the challenge the verify call names. */
  verdict: Record<string, unknown>;
  /** Replace the /v1/verify answer entirely. */
  verifyReply?: () => Response | Promise<Response>;
  /** Replace the /v1/challenge answer entirely. */
  challengeReply?: () => Response | Promise<Response>;
  cardBody: unknown;
  cardStatus: number;
  challenges: Map<string, Record<string, unknown>>;
  calls: { url: string; init?: RequestInit }[];
  jwksKeys: () => unknown[];
  fetch: ReturnType<typeof vi.fn>;
}

/** A fake AVG + Registry behind one fetch. */
export function fakeWorld(): FakeWorld {
  const w: FakeWorld = {
    key: newKey(),
    verdict: {},
    cardBody: card(),
    cardStatus: 200,
    challenges: new Map(),
    calls: [],
    jwksKeys: () => [w.key.jwk],
    fetch: vi.fn(),
  };
  w.fetch.mockImplementation(async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    w.calls.push({ url, init });
    if (url === `${REGISTRY_URL}/v1/entries/by-did/${SERVICE_DID}/agent-card.json`) {
      return jsonResponse(w.cardStatus, w.cardBody);
    }
    if (url === `${AVG_URL}/.well-known/jwks.json`) {
      return jsonResponse(200, { keys: w.jwksKeys() });
    }
    if (url === `${AVG_URL}/v1/challenge`) {
      if (w.challengeReply) return w.challengeReply();
      const req = JSON.parse(String(init?.body)) as Record<string, unknown>;
      const id = randomUUID();
      const created = new Date();
      const challenge = {
        challengeId: id,
        nonce: "n".repeat(43),
        createdAt: created.toISOString(),
        expiresAt: new Date(created.getTime() + 300_000).toISOString(),
        tier: req.tier,
        // AVG lower-cases the action id (z.uuid().transform(toLowerCase)) and signs that value into the verdict.
        actionId: typeof req.actionId === "string" ? req.actionId.toLowerCase() : null,
        credentials: [{ type: "agentCert", accepted: [], acceptedIdIssuers: [] }],
        requestedClaims: ["agentName"],
        service: { name: "Example service", did: SERVICE_DID },
        amount: req.amount ? { valued: true, ...(req.amount as object) } : null,
        destination: req.destination ?? null,
        ageCheck: null,
      };
      w.challenges.set(id, challenge);
      return jsonResponse(201, challenge);
    }
    if (url === `${AVG_URL}/v1/verify`) {
      if (w.verifyReply) return w.verifyReply();
      const req = JSON.parse(String(init?.body)) as { challengeId: string };
      const ch = w.challenges.get(req.challengeId);
      if (!ch) return jsonResponse(404, { code: "PROOF_REQUEST_NOT_FOUND", message: "not found" });
      const payload = verdictPayload({
        jti: ch.challengeId,
        challengeId: ch.challengeId,
        actionId: ch.actionId,
        tier: ch.tier,
        ...w.verdict,
      });
      const verdict = signVerdict(w.key, payload);
      return jsonResponse(200, { decision: payload.decision, reason: payload.reason, challengeId: ch.challengeId, verdict });
    }
    throw new Error(`unexpected fetch ${url}`);
  });
  return w;
}

export const ACTION_ID = "3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e";
export const ACTION_ID_2 = "7a1b2c3d-4e5f-4a6b-9c8d-0e1f2a3b4c5d";

export function decodeHeader(value: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(value, "base64url").toString("utf8")) as Record<string, unknown>;
}

export function proofResponseHeader(challengeId: string, proofToken: string): string {
  return b64u(JSON.stringify({ x401Version: 2, challengeId, proofToken }));
}

export const proofBody = (challengeId: string): Record<string, unknown> => ({
  challengeId,
  presentation: { type: ["VerifiablePresentation"] },
  proof: "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.e30.sig",
  holderPublicKey: `b001${"cd".repeat(32)}00000000`,
});
