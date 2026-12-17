/**
 * The challenge checked against the service card (contract §8.3). The card is the service's agent card from the Zetrix Registry, as the wallet read it. A
 * challenge may never ask for more than the card allows for the called tool's tier: the same rules AVG uses to build it
 * (credential level, ID issuers, Identity VC, claim ceiling, age check). Nothing is made, signed or sent when it does.
 */
import { X401WalletError, X401WalletErrorCode } from "../errors.js";
import { isRecord } from "../guards.js";
import type { ProofRequestV2 } from "./proof-request.js";

/** The Agent Cert claims: always shared, never counted against the ceiling (contract §10.1). */
const VERIFIED_CERT_CLAIMS = ["agentName", "ownerVerified", "evidenceProvider", "evidenceAssuranceLevel", "evidenceDate"];
const BASIC_CERT_CLAIMS = ["agentName"];
const TIERS = [0, 1, 2, 3, 4] as const;
/** Names safe to show the agent (an LLM): the card and the challenge come from outside. */
const SAFE = /^[A-Za-z0-9_.:-]{1,64}$/;

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const records = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.filter(isRecord) : []);

function zetrixOf(card: unknown): Record<string, unknown> | undefined {
  return isRecord(card) && isRecord(card.zetrix) ? card.zetrix : undefined;
}

/** The card's verified endpoints (`zetrix.verifiedEndpoints`), or none when it has no readable list. */
export function verifiedEndpointsOf(card: unknown): string[] {
  return strings(zetrixOf(card)?.verifiedEndpoints);
}

/** The tier the card lists the tool under (`zetrix.policy.tier0` to `tier4`); a recovery tool has none. */
function tierOfTool(policy: Record<string, unknown>, tool: string): number | undefined {
  return TIERS.find((t) => records(policy[`tier${t}`]).some((item) => item.tool === tool));
}

export function checkAgainstCard(req: ProofRequestV2, card: unknown, tool: string): void {
  const notListed = (why: string): X401WalletError =>
    new X401WalletError(X401WalletErrorCode.SERVICE_NOT_LISTED, `The service card does not allow this call: ${why}`, undefined, { challengeId: req.challengeId, next: "stop" });
  const over = (why: string, claims?: string[]): X401WalletError =>
    new X401WalletError(X401WalletErrorCode.CLAIMS_OVER_CEILING, `The challenge asks for more than the service card allows: ${why}`, undefined, {
      challengeId: req.challengeId,
      next: "stop",
      ...(claims ? { missingClaims: claims.filter((c) => SAFE.test(c)).slice(0, 32) } : {}),
    });

  const z = zetrixOf(card);
  if (z === undefined) throw notListed("it is not a Zetrix Registry agent card");
  if (z.listingState !== "Listed") throw notListed("the service is not Listed");
  if (!isRecord(z.didZid) || z.didZid.did !== req.serviceDid) throw notListed("the card is for another service than the challenge");
  if (!isRecord(z.policy)) throw notListed("the card lists no tools");
  const tier = tierOfTool(z.policy, tool);
  if (tier === undefined) throw notListed("the card does not list the called tool under a tier");
  if (tier !== req.tier) throw over(`the challenge is for Tier ${req.tier}, the called tool is Tier ${tier}`);
  const ts = isRecord(z.tierSettings) ? z.tierSettings[`tier${tier}`] : undefined;
  if (!isRecord(ts)) throw over(`the card has no settings for Tier ${tier}`);

  const ch = req.challenge;
  const credentials = records(ch.credentials);

  // The Agent Cert: levels and ID issuers inside the tier's.
  const allowedLevels = ts.agentCert === "either" ? ["verified", "basic"] : typeof ts.agentCert === "string" ? [ts.agentCert] : [];
  const cardIssuers = strings(ts.idIssuers);
  const levels = new Set<string>();
  for (const c of credentials.filter((x) => x.type === "agentCert")) {
    for (const a of records(c.accepted)) {
      if (typeof a.level !== "string" || !allowedLevels.includes(a.level)) throw over("an Agent Cert level the tier does not accept");
      levels.add(a.level);
    }
    if (strings(c.acceptedIdIssuers).some((i) => !cardIssuers.includes(i))) throw over("an ID issuer the tier does not accept");
  }

  // The Identity VC: only on a tier with an identity requirement, and never wider than its ID types and countries.
  const cardTypes = strings(ts.idTypes);
  const countriesLimited = Array.isArray(ts.issuingCountries) && ts.issuingCountries.length > 0; // "ANY" or none: any country
  const cardCountries = strings(ts.issuingCountries);
  for (const c of credentials.filter((x) => x.type === "identityVc")) {
    if (cardTypes.length === 0) throw over("an Identity VC on a tier with no identity requirement");
    if (strings(c.idTypes).some((t) => !cardTypes.includes(t))) throw over("an ID type the tier does not accept");
    if (countriesLimited && (!Array.isArray(c.issuingCountries) || strings(c.issuingCountries).some((x) => !cardCountries.includes(x)))) {
      throw over("issuing countries the tier does not accept");
    }
  }
  for (const c of credentials) {
    const known = c.type === "agentCert" || c.type === "identityVc" || (c.type === "policyVc" && tier >= 1);
    if (!known) throw over("a credential the tier does not ask for");
  }

  // The claims: the Agent Cert's, the tier's own and those they bring (a document number brings the ID type and the
  // issuing country; a tier that limits countries needs the issuing country). Anything else is over the ceiling.
  const verified = levels.size > 0 ? levels.has("verified") : allowedLevels.includes("verified");
  const tierClaims = strings(ts.claims);
  const allowed = new Set([
    ...(verified ? VERIFIED_CERT_CLAIMS : BASIC_CERT_CLAIMS),
    ...tierClaims,
    ...(tierClaims.includes("documentNumber") ? ["ownerIdType", "issuingCountry"] : []),
    ...(countriesLimited ? ["issuingCountry"] : []),
  ]);
  const overClaims = strings(ch.requestedClaims).filter((c) => !allowed.has(c));
  if (overClaims.length > 0) throw over("claims over the tier's ceiling", overClaims);

  // The age check: only on a tier the card sets it for, and only the card's minimum age.
  if (ch.ageCheck !== null && ch.ageCheck !== undefined) {
    if (ts.ageCheck !== true || !isRecord(ch.ageCheck) || ch.ageCheck.value !== z.minimumAge) throw over("an age check the card does not set");
  }
}
