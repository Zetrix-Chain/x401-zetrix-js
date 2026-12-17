/**
 * AVG verdict check (docs/08-wire-contract.md §10.4; AVG integration guide step 5). Fail closed.
 *
 * The verdict is a compact JWS: header `{ alg: ES256, typ: avg-verdict+jwt, kid }`, signature r || s (64 bytes).
 * The key comes from AVG's `/.well-known/jwks.json`, cached for `jwksCacheSec` and fetched again once when the
 * kid is unknown (a rotated key). Only node:crypto is used; no JOSE library.
 */

import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { X401V2Error, X401V2ErrorCode } from "./errors.js";

export interface VerdictPayload {
  iss: string;
  aud: string | string[];
  jti: string;
  iat?: number;
  exp: number;
  decision: "ALLOW" | "DENY";
  reason: string;
  challengeId: string;
  actionId: string | null;
  tier: number;
  serviceDid: string;
  credentialLevel?: string;
  claims?: Record<string, unknown>;
  agentDid?: string;
  ownerDid?: string;
  idIssuer?: string;
  policyTerms?: string;
  serviceVersion?: string;
  missingClaims?: string[];
  results?: { type: string; status: string; reason?: string }[];
}

export interface VerdictVerifierConfig {
  avgUrl: string;
  issuer: string;
  audience: string;
  serviceDid: string;
  jwksCacheSec: number;
  timeoutMs: number;
}

export interface VerdictExpectation {
  challengeId: string;
  actionId: string | null;
  tier: number;
}

/** Clock skew allowed on `iat` (a verdict made "in the future"). */
const IAT_SKEW_SEC = 60;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function invalid(why: string): never {
  throw new X401V2Error(X401V2ErrorCode.VERDICT_INVALID, "The AVG verdict was refused", {}, { internal: `verdict: ${why}` });
}

function part(s: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
  } catch {
    invalid("a part is not base64url JSON");
  }
  if (!isRecord(v)) invalid("a part is not an object");
  return v;
}

export class VerdictVerifier {
  private readonly cfg: VerdictVerifierConfig;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private keys?: { byKid: Map<string, KeyObject>; expiresAt: number };
  private loading?: Promise<void>;

  constructor(cfg: VerdictVerifierConfig, deps: { fetch?: typeof fetch; now?: () => number } = {}) {
    this.cfg = cfg;
    this.fetchFn = deps.fetch ?? ((...a) => fetch(...a));
    this.now = deps.now ?? Date.now;
  }

  /** Make sure AVG's keys are loaded (fetching them if the cache has run out). Throws AVG_UNAVAILABLE. */
  async ready(): Promise<void> {
    if (!this.keys || this.keys.expiresAt <= this.now()) await this.load();
  }

  async verify(jws: string, expect: VerdictExpectation): Promise<VerdictPayload> {
    const parts = jws.split(".");
    if (parts.length !== 3) invalid("it is not a compact JWS");
    const [h, p, s] = parts as [string, string, string];
    const header = part(h);
    if (header.alg !== "ES256") invalid("alg is not ES256");
    if (header.typ !== "avg-verdict+jwt") invalid("typ is not avg-verdict+jwt");
    if (typeof header.kid !== "string" || header.kid === "") invalid("it names no key");
    const signature = Buffer.from(s, "base64url");
    if (signature.length !== 64) invalid("the signature is not 64 bytes");
    const key = await this.key(header.kid);
    if (!cryptoVerify("sha256", Buffer.from(`${h}.${p}`, "utf8"), { key, dsaEncoding: "ieee-p1363" }, signature)) {
      invalid("the signature does not match");
    }
    const v = part(p);
    const nowSec = Math.floor(this.now() / 1000);
    if (v.iss !== this.cfg.issuer) invalid("it is from another issuer");
    const aud = v.aud;
    if (!(aud === this.cfg.audience || (Array.isArray(aud) && aud.includes(this.cfg.audience)))) invalid("it is for another audience");
    if (typeof v.exp !== "number" || v.exp <= nowSec) invalid("it has expired");
    if (typeof v.iat === "number" && v.iat > nowSec + IAT_SKEW_SEC) invalid("it was issued in the future");
    if (v.jti !== expect.challengeId || v.challengeId !== expect.challengeId) invalid("it is for another challenge");
    if (v.actionId !== expect.actionId || v.tier !== expect.tier) invalid("it is for another call");
    if (v.serviceDid !== this.cfg.serviceDid) invalid("it is for another service");
    if (v.decision !== "ALLOW" && v.decision !== "DENY") invalid("its decision is unknown");
    if (typeof v.reason !== "string" || v.reason === "") invalid("it has no reason");
    if (v.decision === "ALLOW" && (typeof v.agentDid !== "string" || v.agentDid === "")) invalid("an ALLOW names no agent");
    return v as unknown as VerdictPayload;
  }

  private async key(kid: string): Promise<KeyObject> {
    // Only verdicts that AVG itself returned reach this point, so a refetch on an unknown kid cannot be driven by the agent.
    let fresh = false;
    if (!this.keys || this.keys.expiresAt <= this.now()) {
      await this.load();
      fresh = true;
    }
    let k = this.keys?.byKid.get(kid);
    if (!k && !fresh) {
      await this.load();
      k = this.keys?.byKid.get(kid);
    }
    if (!k) invalid("its key is not in AVG's key set");
    return k;
  }

  /** One key-set read at a time: callers that arrive during it share it. */
  private load(): Promise<void> {
    if (!this.loading) this.loading = this.fetchKeys().finally(() => (this.loading = undefined));
    return this.loading;
  }

  private async fetchKeys(): Promise<void> {
    const unavailable = (why = "unreadable"): never => {
      throw new X401V2Error(X401V2ErrorCode.AVG_UNAVAILABLE, "AVG's verdict keys cannot be read", {}, { internal: `JWKS: ${why}` });
    };
    let body: unknown;
    try {
      const res = await this.fetchFn(`${this.cfg.avgUrl}/.well-known/jwks.json`, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(this.cfg.timeoutMs),
      });
      if (res.status !== 200) unavailable(`AVG answered ${res.status}`);
      body = await res.json();
    } catch (e) {
      if (e instanceof X401V2Error) throw e;
      unavailable("AVG could not be reached");
    }
    if (!isRecord(body) || !Array.isArray(body.keys)) return unavailable("no key list");
    const byKid = new Map<string, KeyObject>();
    for (const jwk of body.keys) {
      if (!isRecord(jwk) || typeof jwk.kid !== "string" || jwk.kty !== "EC" || jwk.crv !== "P-256") continue;
      try {
        byKid.set(jwk.kid, createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y } as never, format: "jwk" }));
      } catch {
        // a key it cannot use is skipped
      }
    }
    this.keys = { byKid, expiresAt: this.now() + this.cfg.jwksCacheSec * 1000 };
  }
}
