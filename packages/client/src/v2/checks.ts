/**
 * What the agent checks before it answers (contract §8.3). Nothing is made, signed or sent when one fails. The challenge
 * is checked against the service card here (v2/service-card.ts); the Service Cert and owner consent stay the wallet's.
 */
import { X401WalletError, X401WalletErrorCode } from "../errors.js";
import { isRecord } from "../guards.js";
import type { ProofRequestV2 } from "./proof-request.js";
import { checkAgainstCard } from "./service-card.js";

/** The call amount: a decimal number as text with its currency, or `{ valued: false }` when the service cannot value it. */
export type CallAmount = { value: string; currency: string } | { valued: false };

/** The tool call this challenge must be for (Tier 1 to 4). */
export interface ServiceCall {
  actionId: string;
  amount?: CallAmount;
  destination?: string;
}

export interface AnswerChecks {
  /** The service's verified endpoints (Service Cert / agent card `zetrix.verifiedEndpoints`), as the wallet read them. */
  verifiedEndpoints: readonly string[];
  /**
   * The DID of the service those endpoints belong to (its Service Cert / agent card). When given, a challenge naming
   * another service is refused: a service could otherwise relay another service's challenge on its own proof endpoint.
   * `X401Wallet` always passes it.
   */
  serviceDid?: string;
  /** The service's agent card from the Zetrix Registry and the tool called. `X401Wallet` always passes them. */
  card?: { card: unknown; tool: string };
  call?: ServiceCall;
  now: number;
}

function originOf(url: string): { host: string; port: string } | undefined {
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" || u.username !== "" || u.password !== "") return undefined;
    return { host: u.hostname.toLowerCase(), port: u.port === "" ? "443" : u.port };
  } catch {
    return undefined;
  }
}

/** https, no user info, the host is a verified endpoint's host or a sub-domain of it, and the port is that endpoint's. */
function endpointVerified(proofEndpoint: string, verified: readonly string[]): boolean {
  const p = originOf(proofEndpoint);
  if (p === undefined) return false;
  return verified.some((v) => {
    const o = originOf(v);
    return o !== undefined && p.port === o.port && (p.host === o.host || p.host.endsWith(`.${o.host}`));
  });
}

/** The challenge's amount in the call's form, or undefined when it has none. */
function challengeAmount(a: unknown): string | undefined {
  if (!isRecord(a)) return undefined;
  if (a.valued === false) return JSON.stringify({ valued: false });
  return JSON.stringify({ value: a.value, currency: a.currency });
}
const callAmount = (a: CallAmount | undefined): string | undefined =>
  a === undefined ? undefined : "valued" in a && a.valued === false ? JSON.stringify({ valued: false }) : JSON.stringify({ value: (a as { value: string }).value, currency: (a as { currency: string }).currency });

const notForCall = (why: string): X401WalletError => new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, `The challenge is not for this call: ${why}`);

export function checkBeforeAnswer(req: ProofRequestV2, checks: AnswerChecks): void {
  if (!endpointVerified(req.proofEndpoint, checks.verifiedEndpoints)) {
    throw new X401WalletError(X401WalletErrorCode.PROOF_ENDPOINT_NOT_VERIFIED, "The proof endpoint is not https on the domain of the service's verified endpoints");
  }
  if (checks.serviceDid !== undefined && req.serviceDid !== checks.serviceDid) {
    throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, "The challenge is for another service than the one called");
  }
  if (checks.card !== undefined) checkAgainstCard(req, checks.card.card, checks.card.tool);
  if (req.expiresAt <= checks.now) {
    throw new X401WalletError(X401WalletErrorCode.CHALLENGE_EXPIRED, "The challenge has expired", undefined, { challengeId: req.challengeId, next: "new-challenge" });
  }
  if (req.tier === 0) return;
  const call = checks.call;
  if (call === undefined) throw notForCall("a Tier 1 to 4 challenge needs the call it is for");
  if (req.actionId === null || req.actionId.toLowerCase() !== call.actionId.toLowerCase()) throw notForCall("another action id");
  if (req.tier >= 3 && challengeAmount(req.amount) !== callAmount(call.amount)) throw notForCall("another amount");
  if (req.tier === 4 && (req.destination ?? undefined) !== call.destination) throw notForCall("another destination");
}
