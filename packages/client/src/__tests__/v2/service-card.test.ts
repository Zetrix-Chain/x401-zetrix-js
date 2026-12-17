/**
 * The client checks the challenge against the service card before anything is made, signed or sent (contract §8.3).
 * The card is the service's agent
 * card from the Zetrix Registry. The challenge may never ask for more than the card allows for the called tool's tier.
 */
import { describe, expect, it } from "vitest";
import { X401WalletError, X401WalletErrorCode } from "../../errors.js";
import { parseProofRequestV2 } from "../../v2/proof-request.js";
import { checkAgainstCard } from "../../v2/service-card.js";
import { SERVICE_DID, TOOL, challenge, proofRequest, serviceCard } from "./helpers.js";

const VERIFIED_CLAIMS = ["agentName", "ownerVerified", "evidenceProvider", "evidenceAssuranceLevel", "evidenceDate"];
const cert = (levels: string[], issuers: string[]) => ({ type: "agentCert", accepted: levels.map((level) => ({ level, templateId: `t-${level}`, issuerDid: null })), acceptedIdIssuers: issuers });
const req = (over: Record<string, unknown> = {}) => parseProofRequestV2(proofRequest(challenge(over)));
const tier1 = (over: Record<string, unknown> = {}) =>
  req({
    tier: 1,
    actionId: "3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e",
    credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["National ID"], issuingCountries: ["MY"] }, { type: "policyVc" }],
    requestedClaims: [...VERIFIED_CLAIMS, "documentNumber", "ownerIdType", "issuingCountry"],
    ageCheck: { claim: "dob", predicate: "ageOver", value: 21, cutoffDate: "2005-12-16" },
    ...over,
  });
const refused = (f: () => void): X401WalletError => {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(X401WalletError);
    return e as X401WalletError;
  }
  throw new Error("expected a refusal");
};

describe("checkAgainstCard: challenges the card allows", () => {
  it("Tier 0, either cert, Agent Cert claims only", () => {
    expect(() => checkAgainstCard(req({ credentials: [cert(["verified", "basic"], ["mydigitalid"])], requestedClaims: VERIFIED_CLAIMS }), serviceCard(), TOOL[0])).not.toThrow();
  });

  it("Tier 1 with the Identity VC, the tier's claim, the claims it brings and the card's age check", () => {
    expect(() => checkAgainstCard(tier1(), serviceCard(), TOOL[1])).not.toThrow();
  });

  it("fewer ID issuers than the card accepts", () => {
    expect(() => checkAgainstCard(req({ tier: 3, actionId: "a", credentials: [cert(["verified"], ["onfido"]), { type: "policyVc" }], requestedClaims: VERIFIED_CLAIMS }), serviceCard(), TOOL[3])).not.toThrow();
  });

  it('any issuing country when the card says "ANY"', () => {
    const ch = req({ tier: 4, actionId: "a", credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["Passport"], issuingCountries: "any" }, { type: "policyVc" }], requestedClaims: VERIFIED_CLAIMS });
    expect(() => checkAgainstCard(ch, serviceCard(), TOOL[4])).not.toThrow();
  });
});

describe("checkAgainstCard: SERVICE_NOT_LISTED", () => {
  it.each([
    ["the card is not an object", () => "card"],
    ["the card has no zetrix block", () => ({ name: "x" })],
    ["the listing is Suspended", () => serviceCard({ listingState: "Suspended" })],
    ["the card is for another service", () => serviceCard({ didZid: { did: `did:zid:${"cd".repeat(32)}` } })],
    ["the card has no tool list", () => serviceCard({ policy: undefined })],
  ])("%s", (_n, card) => {
    const e = refused(() => checkAgainstCard(req(), card() as never, TOOL[0]));
    expect(e.code).toBe(X401WalletErrorCode.SERVICE_NOT_LISTED);
    expect(e.info).toMatchObject({ next: "stop" });
  });

  it.each([["a tool the card does not list", "Unknown"], ["a recovery tool (no tier)", "ResetOwner"]])("%s", (_n, tool) => {
    expect(refused(() => checkAgainstCard(req(), serviceCard(), tool)).code).toBe(X401WalletErrorCode.SERVICE_NOT_LISTED);
  });
});

describe("checkAgainstCard: CLAIMS_OVER_CEILING (the challenge asks for more than the card allows)", () => {
  it.each([
    ["a tier other than the tool's", () => req({ tier: 1, actionId: "a" }), TOOL[0], serviceCard()],
    ["a tier the card has no settings for", () => req({ tier: 3, actionId: "a", credentials: [cert(["verified"], ["mydigitalid"])] }), TOOL[3], serviceCard({ tierSettings: { tier0: { agentCert: "either", idIssuers: ["mydigitalid"] } } })],
    ["a Basic cert on a Verified-only tier", () => tier1({ credentials: [cert(["verified", "basic"], ["mydigitalid"])] }), TOOL[1], serviceCard()],
    ["an ID issuer the tier does not accept", () => tier1({ credentials: [cert(["verified"], ["mydigitalid", "onfido"])] }), TOOL[1], serviceCard()],
    ["an Identity VC on a tier with no identity requirement", () => req({ credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["National ID"], issuingCountries: "any" }] }), TOOL[0], serviceCard()],
    ["an ID type the tier does not accept", () => tier1({ credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["Passport"], issuingCountries: ["MY"] }] }), TOOL[1], serviceCard()],
    ["any country when the tier limits them", () => tier1({ credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["National ID"], issuingCountries: "any" }] }), TOOL[1], serviceCard()],
    ["a country the tier does not list", () => tier1({ credentials: [cert(["verified"], ["mydigitalid"]), { type: "identityVc", idTypes: ["National ID"], issuingCountries: ["MY", "SG"] }] }), TOOL[1], serviceCard()],
    ["an identity claim the tier does not allow", () => req({ tier: 3, actionId: "a", credentials: [cert(["verified"], ["mydigitalid"])], requestedClaims: [...VERIFIED_CLAIMS, "documentNumber"] }), TOOL[3], serviceCard()],
    ["a Verified claim on a Basic-only tier", () => req({ credentials: [cert(["basic"], [])], requestedClaims: ["agentName", "ownerVerified"] }), TOOL[0], serviceCard({ tierSettings: { tier0: { agentCert: "basic" } } })],
    ["an age check on a tier without one", () => req({ ageCheck: { claim: "dob", predicate: "ageOver", value: 21, cutoffDate: "2005-12-16" } }), TOOL[0], serviceCard()],
    ["another minimum age than the card's", () => tier1({ ageCheck: { claim: "dob", predicate: "ageOver", value: 18, cutoffDate: "2008-12-16" } }), TOOL[1], serviceCard()],
  ])("%s", (_n, ch, tool, card) => {
    const e = refused(() => checkAgainstCard(ch(), card, tool));
    expect(e.code).toBe(X401WalletErrorCode.CLAIMS_OVER_CEILING);
    expect(e.info).toMatchObject({ next: "stop" });
  });

  it("names the claims over the ceiling", () => {
    const ch = req({ tier: 3, actionId: "a", credentials: [cert(["verified"], ["mydigitalid"])], requestedClaims: [...VERIFIED_CLAIMS, "documentNumber", "ownerName"] });
    expect(refused(() => checkAgainstCard(ch, serviceCard(), TOOL[3])).info?.missingClaims).toEqual(["documentNumber", "ownerName"]);
  });

  it("the challenge's service must be the card's", () => {
    const ch = req({ service: { name: "x", did: `did:zid:${"ef".repeat(32)}` } });
    expect(refused(() => checkAgainstCard(ch, serviceCard(), TOOL[0])).code).toBe(X401WalletErrorCode.SERVICE_NOT_LISTED);
    expect(SERVICE_DID).not.toBe(ch.serviceDid);
  });
});
