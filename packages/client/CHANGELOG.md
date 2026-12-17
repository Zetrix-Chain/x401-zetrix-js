# Changelog — x401-zetrix-client

## 0.3.0

### Added: x401 version 2, the service-verified flow

The wallet answers a version 2 `PROOF-REQUEST` (an AVG challenge) by posting a presentation and a
signed proof to the service's proof endpoint, and gets back the proof token for the repeated call.
Wire format: `docs/08-wire-contract.md` §7 to §15 (**draft**; see its §15 for the open points).

- `X401Wallet.respondToServiceChallenge(header, context)` and `answer(...)`, which picks v1 or v2
  from the message (`flow`: `oid4vp` default, `service-verified`, `auto`).
- `ServiceAnswerContext`: `holderDid`, `serviceDid`, `serviceCard` (the service's agent card from
  the Zetrix Registry), `tool` (the tool called), optional `verifiedEndpoints` (default: the
  card's) and `call` (required for Tier 1 to 4).
- Before anything is asked of the wallet, signed or sent, the SDK checks that the challenge names
  the called service; that the proof endpoint is `https` on a verified endpoint's host (or a
  sub-domain) and port; that the challenge fits the service card for the called tool (tier, Agent
  Cert levels, ID issuers, Identity VC, requested claims, age check); that it has not expired; and,
  for Tier 1 to 4, that the action id, amount and destination are the call's.
- Action id: `newActionId()`; the answer carries the `X401-ACTION-ID` header for the call.
- Tier 0 proof tokens are kept in memory and reused until they expire (`cachedServiceProof`);
  `isProofTokenRejected` / `proofTokenRejected` drop one the service refused.
- Proof: RFC 8785 JCS challenge hash (own implementation, Node 18+) and an EdDSA JWS signed by the
  injected `HolderSigner`; the signer's key and signature are checked before sending. A 128-hex
  signature (Wallet BE form) is accepted.
- Building blocks exported: `parseProofRequestV2`, `proofRequestVersion`, `checkBeforeAnswer`,
  `checkAgainstCard`, `verifiedEndpointsOf`, `jcs`, `challengeHash`, `holderDidOf`,
  `holderPublicKeyOf`, `buildProof`, `proofSigningInput`, `postProof`, `encodeProofResponseV2`.
- New error codes: `SERVICE_NOT_LISTED`, `CLAIMS_OVER_CEILING`, `PROOF_ENDPOINT_NOT_VERIFIED`,
  `CHALLENGE_EXPIRED`, `PROOF_POST_FAILED`, `PROOF_DENIED`, `PROOF_TOKEN_INVALID`.
  `X401WalletError.info` tells the agent what to do next (`next`: `stop`, `new-challenge`,
  `retry-later`) with `status`, `serviceCode`, `challengeId`, `missingClaims`, `detail`,
  `retryAfterSec`. Text from the service is bounded and cleaned before it reaches the agent.
- Config: `flow`, `actionIdHeader` (default `X401-ACTION-ID`), `proofPostTimeoutMs`
  (default 15000). `flow: "service-verified"` needs no OID4VP URL.
- Deps: `presentation` (`PresentationProvider`) and `fetch`, `now`; `vc` is now optional.

### Changed

- The default flow stays `oid4vp`: code written for 0.2.x keeps working with no change.
- `ResolvedX401WalletConfig` has three new required fields (`flow`, `actionIdHeader`,
  `proofPostTimeoutMs`). Code that builds one by hand (for `new Oid4vpWalletClient(cfg)`) must add
  them; code that uses `defineConfig` is not affected.
- Under `flow: "service-verified"`, `respondToChallenge` (version 1) is refused.

### Unchanged

- Version 1 (OID4VP + HMAC result, contract §1 to §6) and its exports.
- No new runtime dependency. Node 18 or later.
