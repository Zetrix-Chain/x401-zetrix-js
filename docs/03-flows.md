# Flows

> Cross-references: §01 for architecture, §04/§05 for the APIs, §08 for the wire contract.

## The 401 Proof-Required sequence (both legs)

The agent (via its wallet/MCP) hits a protected route. **Part A (server)** challenges;
**Part B (client)** parses the challenge, obtains a proof, and relays a `PROOF-RESPONSE`;
Part A verifies, and the route is served or rejected. The two legs below are the two SDKs.

```mermaid
sequenceDiagram
    autonumber
    participant AG as Agent
    participant W as Wallet / MCP (x401-zetrix-client)
    participant RS as Resource Server (x401-zetrix-server)
    participant O as OID4VP backend

    Note over RS: ── Leg 1: RS challenge (Part A) ──
    AG->>RS: GET /protected  (no PROOF-RESPONSE)
    RS->>O: POST /v1/verification/request  (Bearer apiKey, callbackUrl:null → sync-HMAC)
    O-->>RS: VerificationData { requestId, requestUri, nonce, expiresAt }
    RS-->>AG: 401 Proof Required + PROOF-REQUEST (base64url JSON)

    Note over W,O: ── Leg 2: Wallet respond (Part B) ──
    AG->>W: PROOF-REQUEST
    W->>W: parseProofRequest(header)
    W->>O: GET /v1/presentation/{requestId}
    O-->>W: PresentationDefinition { credentialQuery, nonce, responseUri, expiresAt }
    W->>W: buildVp() — vc.createVp() (delegated) + signer.sign(nonce) (delegated)
    W->>O: POST /v1/presentation/submit  (vp + ed25519_public_key + bbs_public_key)
    O-->>W: signed result + X-Callback-Signature + X-Callback-Timestamp (sync-HMAC)
    W->>W: packageProofResponse() → PROOF-RESPONSE
    W-->>AG: PROOF-RESPONSE

    Note over RS: ── Leg 3: RS verify (Part A) ──
    AG->>RS: GET /protected  (Retry + PROOF-RESPONSE)
    RS->>RS: parseProofResponse(header)
    RS->>RS: verifyProofResponse() — fail closed, in order:
    Note right of RS: 1. HMAC (timing-safe)      → BAD_SIGNATURE<br/>2. freshness ≤ ttl         → STALE_TIMESTAMP<br/>3. presentationId == reqId → SESSION_MISMATCH<br/>4. verified && VERIFIED    → PROOF_NOT_VERIFIED
    alt all checks pass
        RS-->>AG: 200 OK  (claims on req.x401Claims)
    else any check fails
        RS-->>AG: 403 Forbidden + PROOF-RESULT { code, message }
    end
```

## Step-by-step

### Leg 1 — RS challenge (Part A)

1. **Request without proof** — the agent calls a protected route with no `PROOF-RESPONSE`.
2. **Mint verification request** — the SDK calls `POST /v1/verification/request` with the
   Bearer API key and `callbackUrl: null` (sync-HMAC). Transport failure →
   `OID4VP_UNAVAILABLE`; non-2xx → `REQUEST_CREATE_FAILED`.
3. **Challenge** — the SDK returns `401` (reason `Proof Required`) with the `PROOF-REQUEST`
   header (and the same JSON as the body).

### Leg 2 — Wallet respond (Part B)

4. **Parse** — `parseProofRequest()` base64url-decodes the `PROOF-REQUEST` into
   `verificationData`, `credentialRequirements`, `requestId`, `requestUri`, `nonce`.
   Malformed → `MALFORMED_PROOF_REQUEST`.
5. **Fetch DCQL** — `getPresentation(requestId)` → `GET /v1/presentation/{id}` returns the
   `credentialQuery`, `nonce`, `responseUri`. Non-2xx → `DEFINITION_FETCH_FAILED`; transport
   → `OID4VP_UNAVAILABLE`.
6. **Build VP** — `buildVp()` delegates derivation to the `VcProofProvider`
   (`vc.createVp(...)`, failure → `VP_BUILD_FAILED`) and holder-binding signs the verifier
   nonce via the `HolderSigner` (`signer.sign(def.nonce)`, failure → `SIGN_FAILED`),
   assembling the VP with the verifier nonce bound in.
7. **Submit** — `submitPresentation()` → `POST /v1/presentation/submit` (+
   `ed25519_public_key`, `bbs_public_key`). In sync-HMAC mode the response carries the signed
   result. Non-2xx → `SUBMIT_FAILED`.
8. **Package** — `packageProofResponse()` wraps the verbatim `payload` + `X-Callback-Signature`
   + `X-Callback-Timestamp` into a `PROOF-RESPONSE` (never re-serializing the payload). The
   agent replays it to the RS.

### Leg 3 — RS verify (Part A)

9. **Retry with proof** — the agent retries with the `PROOF-RESPONSE` header.
10. **Parse** — `parseProofResponse()` extracts the verbatim `payload` string (never
    re-serialized, so the HMAC recomputes exactly).
11. **Verify (fail closed)** — `verifyProofResponse()` runs HMAC → freshness → session
    binding → status, returning a `ProofVerdict`.
12. **Allow or reject** — allowed → serve the route (claims exposed to the handler);
    rejected → `403` with a `PROOF-RESULT` error.

> Note: the client never verifies the HMAC — it relays the backend's signed result. The
> server never talks to the wallet — the agent shuttles headers between the two legs.

## x401 v2: the one AVG flow (server side)

Version 2 (contract §7 to §15) runs next to v1. The service uses `X401ServiceVerifier`; the agent's
wallet answers with the client SDK. Every check below fails closed.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (wallet)
    participant S as Service (X401ServiceVerifier)
    participant R as Zetrix Registry
    participant G as AVG
    A->>S: tool call + X401-ACTION-ID
    S->>R: GET agent card by service DID (cached 60 s)
    R-->>S: zetrix.policy (tools per tier)
    Note over S: tool listed? action id a UUID, not run before?
    S->>G: POST /v1/challenge { tier, actionId (Tier 1-4), amount (3-4), destination (4) }
    G-->>S: 201 challenge
    S-->>A: 401 + PROOF-REQUEST { x401Version: 2, challenge, proofEndpoint }
    A->>S: POST proofEndpoint { challengeId, presentation, proof, holderPublicKey }
    S->>G: POST /v1/verify (the four fields, unchanged)
    G-->>S: 200 { verdict (ES256 JWS) }
    Note over S: verdict checks (JWKS); Tier 1-4: owner's terms vs card, service limits
    S-->>A: 200 { proofToken, expiresIn }
    A->>S: tool call + X401-ACTION-ID + PROOF-RESPONSE { challengeId, proofToken }
    Note over S: token check; action id claimed once per agent
    S-->>A: tool result
```

Where the tier is checked:

| Step | Check | Refusal |
|---|---|---|
| Call, before a challenge | `X401-ACTION-ID` is a UUID (compared in lower case). | `ACTION_ID_MISSING` |
| Call, before a challenge | The tool is on the service's agent card (not a recovery tool), and the entry is Listed; its tier comes from the card. | `TOOL_NOT_LISTED`, `REGISTRY_UNAVAILABLE` |
| Call, before a challenge | Tier 3 and 4: the amount, Tier 4: the destination, are in the documented form. The action id has not run. | `INVALID_REQUEST`, `ACTION_ID_REUSED` |
| AVG challenge and verify | AVG applies the tier's rules from the same card and checks the PolicyVC. | AVG DENY reason |
| Verdict | Signature, issuer, audience, expiry, challenge, action id, tier and service DID. | `VERDICT_INVALID` |
| Verdict, Tier 1 to 4 | The tool is enabled in the owner's terms and every card setting has a value of the right type; then the service's own `checkPolicy`. | `POLICY_BLOCKED` + `detail`, `POLICY_LIMIT_EXCEEDED` |
| Repeated call | Tier 0: a reusable token, Tier 0 tools only. Tier 1 to 4: single use, same tool, action id, amount and destination. | `PROOF_TOKEN_INVALID` |
