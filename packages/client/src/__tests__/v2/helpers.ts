/**
 * Test doubles for the x401 v2 client: the frozen vectors, a real Ed25519 holder key made from the vectors' seed (so
 * proofs are signed and checked for real), and builders for a PROOF-REQUEST v2 and a proof endpoint answer.
 */
import { createPrivateKey, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { vi } from "vitest";

interface HashVector { name: string; challenge: Record<string, unknown>; canonical: string; sha256: string }
interface ProofVector { name: string; challengeVector: string; header: string; payload: string; signingInput: string; signatureHex: string; proof: string; proofWalletForm: string }
export interface Vectors {
  holder: { seedHex: string; rawPublicKeyHex: string; holderPublicKey: string; holderDid: string };
  challengeHash: HashVector[];
  proof: ProofVector[];
  proofRequest: { json: string; headerValue: string; challengeVector: string };
  proofResponse: { json: string; headerValue: string };
  proofPost: { body: Record<string, unknown> };
}

export const V: Vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../../../docs/vectors/x401-v2-vectors.json", import.meta.url)), "utf8"),
);

export const hashVector = (name: string): HashVector => V.challengeHash.find((h) => h.name === name)!;
export const proofVector = (name: string): ProofVector => V.proof.find((p) => p.name === name)!;

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
export const holderKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(V.holder.seedHex, "hex")]), format: "der", type: "pkcs8" });
export const HOLDER_DID = V.holder.holderDid;
export const HOLDER_PUBLIC_KEY = V.holder.holderPublicKey;

/** A signer like the wallet's: Ed25519 over the UTF-8 input, the signature as 128 hex characters. */
export function walletSigner(over: Partial<{ publicKey: string; flip: boolean; fail: boolean }> = {}) {
  return {
    sign: vi.fn(async (input: string) => {
      if (over.fail) throw new Error("Wallet BE unavailable");
      const sig = sign(null, Buffer.from(input, "utf8"), holderKey);
      if (over.flip) sig[10] ^= 0xff;
      return { signBlob: sig.toString("hex"), publicKey: over.publicKey ?? HOLDER_PUBLIC_KEY };
    }),
  };
}

export const SERVICE_DID = `did:zid:${"ab".repeat(32)}`;
export const PROOF_ENDPOINT = "https://api.example-service.test/x401/proof";
export const VERIFIED = ["https://api.example-service.test/v1"];
export const ACTION_ID = "3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e";

/** The tools of the service card below, by tier. */
export const TOOL = { 0: "GetPrices", 1: "GetBalance", 3: "PlaceOrder", 4: "Withdraw" } as const;

/** The service's agent card as the Zetrix Registry serves it (GET /v1/agents/{did}/card), only the fields the client reads. */
export function serviceCard(zetrix: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "Example Service",
    zetrix: {
      listingState: "Listed",
      didZid: { did: SERVICE_DID },
      verifiedEndpoints: VERIFIED,
      minimumAge: 21,
      tierSettings: {
        tier0: { agentCert: "either", idIssuers: ["mydigitalid"] },
        tier1: { agentCert: "verified", idIssuers: ["mydigitalid"], idTypes: ["National ID"], issuingCountries: ["MY"], claims: ["documentNumber"], ageCheck: true },
        tier3: { agentCert: "verified", idIssuers: ["mydigitalid", "onfido"] },
        tier4: { agentCert: "verified", idIssuers: ["mydigitalid"], idTypes: ["National ID", "Passport"], issuingCountries: "ANY" },
      },
      policy: {
        serviceVersion: "1.0.0",
        tier0: [{ tool: "GetPrices", endpoint: "/v1/prices", description: "Read the public prices" }],
        tier1: [{ tool: "GetBalance", endpoint: "/v1/balance", description: "Read the account balance" }],
        tier2: [],
        tier3: [{ tool: "PlaceOrder", endpoint: "/v1/orders", description: "Place an order" }],
        tier4: [{ tool: "Withdraw", endpoint: "/v1/withdraw", description: "Withdraw money" }],
        recovery: [{ tool: "ResetOwner", endpoint: "/v1/reset", description: "Reset the owner" }],
      },
      ...zetrix,
    },
  };
}

/** A challenge as AVG issues it, valid for 5 minutes from `now`. */
export function challenge(over: Record<string, unknown> = {}, now = Date.now()): Record<string, unknown> {
  return {
    challengeId: randomUUID(),
    nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U",
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 300_000).toISOString(),
    tier: 0,
    actionId: null,
    credentials: [{ type: "agentCert", accepted: [], acceptedIdIssuers: ["mydigitalid"] }],
    requestedClaims: ["agentName"],
    service: { name: "Example Service", did: SERVICE_DID },
    amount: null,
    destination: null,
    ageCheck: null,
    ...over,
  };
}

export const b64u = (v: string | Buffer): string => Buffer.from(v).toString("base64url");

/** The PROOF-REQUEST header value for a challenge. */
export function proofRequest(ch: Record<string, unknown>, over: Record<string, unknown> = {}): string {
  return b64u(JSON.stringify({ x401Version: 2, challenge: ch, proofEndpoint: PROOF_ENDPOINT, ...over }));
}

export function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

/** A proof endpoint that answers 200 with a token, recording what was posted. */
export function proofEndpoint(answer?: (body: Record<string, unknown>) => Response) {
  const posts: { url: string; init: RequestInit; body: Record<string, unknown> }[] = [];
  const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    posts.push({ url: String(url), init: init!, body });
    if (answer) return answer(body);
    return jsonResponse(200, { x401Version: 2, challengeId: body.challengeId, proofToken: `pt_${randomUUID()}`, expiresIn: 900 });
  });
  return { fetch: fetch as unknown as typeof globalThis.fetch, posts, spy: fetch };
}

export const decode = (header: string): Record<string, unknown> => JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
