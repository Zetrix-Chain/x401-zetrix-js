/** PROOF-REQUEST version 2: telling v1 from v2 (contract §8.4) and reading a v2 one (§8.1, §8.2). */
import { X401WalletError, X401WalletErrorCode } from "../errors.js";
import { isNonBlankString, isRecord } from "../guards.js";
import { challengeHash } from "./jcs.js";

/** A v2 PROOF-REQUEST. `challenge` is AVG's challenge exactly as received: it is what gets hashed and signed. */
export interface ProofRequestV2 {
  challenge: Record<string, unknown>;
  proofEndpoint: string;
  challengeId: string;
  tier: 0 | 1 | 2 | 3 | 4;
  /** epoch ms */
  expiresAt: number;
  actionId: string | null;
  amount: unknown;
  destination: unknown;
  /** challenge.service.did */
  serviceDid: string;
  /** §9.1 hash of the challenge, computed while reading it, so a challenge that cannot be hashed is refused up front. */
  challengeHash: string;
}

/** A challenge id that is safe to show to the agent: short, no spaces or control characters. */
const CHALLENGE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
/** ISO 8601 in UTC, as the contract says (§8.2): 2026-12-10T08:05:00Z or with fractions of a second. */
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

const malformed = (message: string, cause?: unknown): X401WalletError => new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, message, cause);

function decode(header: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
  } catch (cause) {
    throw malformed("PROOF-REQUEST is not valid base64url(UTF-8 JSON)", cause);
  }
  if (!isRecord(v)) throw malformed("PROOF-REQUEST: decoded value is not an object");
  return v;
}

/** 1 when x401Version is absent, 2 when it is 2; anything else is MALFORMED_PROOF_REQUEST. */
export function proofRequestVersion(header: string): 1 | 2 {
  const v = decode(header);
  if (!("x401Version" in v)) return 1;
  if (v.x401Version === 2) return 2;
  throw malformed("PROOF-REQUEST: unsupported x401Version");
}

export function parseProofRequestV2(header: string): ProofRequestV2 {
  const v = decode(header);
  if (v.x401Version !== 2) throw malformed("PROOF-REQUEST: not version 2");
  const c = v.challenge;
  if (!isRecord(c)) throw malformed('PROOF-REQUEST: "challenge" must be an object');
  if (!isNonBlankString(v.proofEndpoint)) throw malformed('PROOF-REQUEST: "proofEndpoint" must be a URL');
  if (typeof c.challengeId !== "string" || !CHALLENGE_ID.test(c.challengeId)) throw malformed("PROOF-REQUEST: the challenge has no usable challengeId");
  if (typeof c.tier !== "number" || !Number.isInteger(c.tier) || c.tier < 0 || c.tier > 4) throw malformed("PROOF-REQUEST: the challenge tier must be 0 to 4");
  const expiresAt = typeof c.expiresAt === "string" && ISO_UTC.test(c.expiresAt) ? Date.parse(c.expiresAt) : NaN;
  if (Number.isNaN(expiresAt)) throw malformed("PROOF-REQUEST: the challenge expiresAt is not ISO 8601 UTC");
  if (c.actionId !== null && c.actionId !== undefined && typeof c.actionId !== "string") throw malformed("PROOF-REQUEST: the challenge actionId must be text or null");
  if (!isRecord(c.service) || !isNonBlankString(c.service.did)) throw malformed("PROOF-REQUEST: the challenge does not name its service");
  let hash: string;
  try {
    hash = challengeHash(c);
  } catch (cause) {
    throw malformed("PROOF-REQUEST: the challenge holds a value that cannot be hashed (§9.1)", cause);
  }
  return {
    challenge: c,
    proofEndpoint: v.proofEndpoint,
    challengeId: c.challengeId,
    tier: c.tier as ProofRequestV2["tier"],
    expiresAt,
    actionId: typeof c.actionId === "string" ? c.actionId : null,
    amount: c.amount ?? null,
    destination: c.destination ?? null,
    serviceDid: c.service.did,
    challengeHash: hash,
  };
}
