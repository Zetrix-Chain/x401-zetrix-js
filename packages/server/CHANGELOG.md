# Changelog — x401-zetrix-server

## 0.3.0

### Added: x401 version 2, the service-verified flow

The service asks the Agent Verification Gateway (AVG) for a challenge, the agent's wallet proves
its identity on the service's own proof endpoint, AVG gives a signed verdict, and the service hands
the agent a short-lived proof token for the repeated call. Wire format: `docs/08-wire-contract.md`
§7 to §15 (**draft**; see its §15 for the open points).

- `X401ServiceVerifier` (`handleCall`, `handleProof`, `checkPolicy` and `onAction` hooks) and
  `defineServiceConfig` (`avgUrl`, `audience`, `serviceDid`, `registryUrl`, `proofEndpoint`
  required; `avgApiKey`, `avgIssuer`, timeouts, caches and header names optional).
- Express helpers: `requireServiceProof`, `serviceProofEndpoint`.
- Tools and tiers come from the service's own agent card in the Zetrix Registry
  (`RegistryToolCatalog`, `parseCardPolicy`): an entry that is not Listed and active is refused;
  failures are never cached and fail closed.
- Owner terms: `checkPolicyTerms` — `POLICY_BLOCKED` with a `detail` (`TOOL_NOT_ENABLED`,
  `SETTING_MISSING`, `SETTING_WRONG_TYPE`, `TERMS_UNREADABLE`); `POLICY_LIMIT_EXCEEDED` separate.
- `VerdictVerifier`: AVG's ES256 verdict checked against its JWKS (issuer, audience, expiry,
  challenge, action id, tier, service, decision).
- Action id: every tool call carries one in `X401-ACTION-ID`; a call without one is refused and
  each id runs at most once per agent (`ActionLedger`).
- Proof token: a bearer token recorded for the agent DID, the action id and the checked call
  (tool, amount, destination). Tier 0 tokens live 900 s by default (300 to 1800), Tier 1 to 4
  tokens 120 s and single use.
- Stores: `ChallengeStore`, `TokenStore`, `ActionLedger` interfaces with in-memory versions.
  The in-memory versions hold one process only; give your own (for example Redis) when the
  service runs on more than one instance.
- `X401V2ErrorCode`, `X401V2Error`, `v2StatusOf`, `v2ErrorReply`; `encodeProofRequestV2`,
  `decodeProofResponseV2`.

### Unchanged

- Version 1 (`X401Verifier`, OID4VP + HMAC result, contract §1 to §6): same API, config and
  behaviour. No v1 export was removed or changed.
- No new runtime dependency. Node 18 or later.

### Before you use version 2

- The AVG your service points at must offer the challenge and verify API, and your service must
  be Listed in the Zetrix Registry with its tools under tiers and a verified proof endpoint.
- Agents need `x401-zetrix-client` 0.3.0 or later (it sends the action id and answers v2).
