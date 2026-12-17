# Wire contract (LOCKED)

> **This contract is canonical and MUST stay byte-identical across all four implementations**
> — Node/Java × server/client. The same section is committed to `x401-zetrix-js` and
> `x401-zetrix-java`, and both the server (Part A) and client (Part B) packages produce and
> consume it identically. The HMAC message construction, base64 encoding, header names,
> header envelope encoding, and the Part A error-code enum must produce identical bytes
> everywhere — **any RS SDK must verify any wallet SDK's `PROOF-RESPONSE`.** Any change lands
> in **both** repos together, with the shared test vectors (§5) updated in lockstep.

> **Two versions.** §1 to §6 are **x401 version 1** (OID4VP + HMAC result), LOCKED and unchanged.
> §7 to §15 are **x401 version 2** (AVG challenge, proof endpoint, proof token), **DRAFT for review**.
> Both versions live side by side: a v2 message always carries `"x401Version": 2`; a message without
> it is version 1 (§8.4).

## 1. Headers

| Header | Direction | Default name |
|---|---|---|
| Proof challenge | RS → client (on 401) | `PROOF-REQUEST` |
| Proof result | client → RS (on retry) | `PROOF-RESPONSE` |

Header names are configurable but default to the above.

## 2. `PROOF-REQUEST` (challenge)

Header value = **base64url(UTF-8 JSON)** of:

```json
{
  "verification_data": { "requestUri": "...", "nonce": "...", "expiresAt": "..." },
  "credential_requirements": { /* echoed CredentialRequirements */ },
  "request_id": "<presentationId>",
  "nonce": "<verifier nonce>",
  "request_uri": "<OID4VP request_uri>"
}
```

The same JSON object is ALSO returned as the HTTP 401 response body (for clients that read
the body instead of the header). The `401` response status is `401` with reason phrase
`Proof Required`.

## 3. `PROOF-RESPONSE` (result relayed by the wallet/MCP)

Header value = **base64url(UTF-8 JSON)** of the envelope:

```json
{
  "payload": "<raw payloadJson string — VERBATIM, as HMAC'd by the backend>",
  "signature": "<base64 HMAC-SHA256>",
  "timestamp": "2026-02-23T10:30:00Z"
}
```

- `payload` is the exact string the OID4VP backend signed. Parsers MUST extract it
  byte-for-byte (do not re-serialize) so HMAC recomputation matches.
- `payload`, once parsed as JSON, contains: `presentationId`, `verified` (boolean),
  `status` (string), `verifiedClaims` (object, optional).
- `timestamp` is an **ISO-8601 instant string**, generated upstream by the OID4VP
  verifier via `ZonedDateTime.now().format(DateTimeFormatter.ISO_INSTANT)` — same
  format as the `X-Callback-Timestamp` header on its existing async callback path
  (see `zetrix-oid4vp`'s `docs/signed-verification-result-design.md` §4.1). This is
  **variable-precision, not fixed-millisecond**: `ISO_INSTANT` omits the fractional
  part entirely when sub-second nanos are zero, and otherwise prints 3, 6, or 9
  fraction digits — it does **not** behave like JS `Date.prototype.toISOString()`,
  which always pads to exactly 3 digits. Implementations MUST treat `timestamp` as
  an **opaque, verbatim string** — same rule as `payload` — and never regenerate,
  reformat, or re-parse-and-reprint it before using it in the HMAC message, or the
  signature will fail to match.

## 4. HMAC + verification algorithm

```
message   = timestamp + "." + payload            // payload = the verbatim string, not re-encoded
                                                   // timestamp = the ISO-8601 string, used verbatim
signature = base64( HMAC_SHA256(message, callbackSecret) )
```

`verifyProofResponse(pr, expectedRequestId, cfg)` performs, in order, **failing closed**:

1. **HMAC** — recompute over `timestamp + "." + payload` using the `timestamp` string
   verbatim (never reformatted); **timing-safe** compare to `signature`. Mismatch →
   `BAD_SIGNATURE`.
2. **Freshness** — parse `timestamp` as an ISO-8601 instant (e.g. `Instant.parse` /
   `new Date(timestamp)`) to compute an epoch for comparison only — the parsed value
   is never used to reconstruct the HMAC message. The window is **symmetric**:
   `|now - epoch| ≤ proofResponseTtl` (default 300 s), rejecting both stale timestamps
   and implausibly-future ones (clock-skew / replay guard). Unparseable, stale, or
   too-far-future → `STALE_TIMESTAMP`.
3. **Session binding** — `payload.presentationId === expectedRequestId`. Mismatch →
   `SESSION_MISMATCH`.
4. **Status** — `payload.verified === true && payload.status === "VERIFIED"`. Else →
   `PROOF_NOT_VERIFIED`.

All pass → `ProofVerdict { allowed: true, status, claims }`. Any failure → `allowed: false`
with `errorCode`/`errorMessage`.

> **Cross-repo alignment note (confirmed 2026-07-14):** the ISO-8601 timestamp,
> `X-Callback-Signature`/`X-Callback-Timestamp` headers, HMAC construction, and 4-field
> payload above are confirmed against the real OID4VP verifier
> backend (`SyncVerificationResultPayload`,
> `PresentationController.submitPresentation`). The **HMAC is over `timestamp + "." +
> signed_result`**, where `signed_result` is the exact serialized
> `{presentationId, verified, status, verifiedClaims}` string — which matches the §5
> frozen vector. This LOCKED server↔client wire is unchanged.
>
> **OID4VP-backend boundary (NOT part of this locked wire):** the backend wraps every
> HTTP response in `ResponseWrapper<T>` (`{ object, messages, success }`); the
> presentation definition (`GET /v1/presentation/{id}`) is **snake_case**
> (`presentation_id`, `credential_query`, `response_uri`, `expires_at`); and the submit
> response carries the signed payload in the `object.signed_result` field. The SDK OID4VP
> clients (`Oid4vpClient`, `Oid4vpWalletClient`) unwrap `.object`, map these fields, and
> extract `signed_result`. This boundary is backend-facing and may still
> evolve; the locked PROOF-REQUEST/PROOF-RESPONSE + HMAC formats do not.

## 5. Shared test vectors

This canonical vector is shared with `x401-zetrix-java` so both SDKs verify identically:

```
callbackSecret : "test-callback-secret-0123456789"
timestamp      : "2026-02-23T10:30:00Z"
payload        : {"presentationId":"req_abc123","verified":true,"status":"VERIFIED","verifiedClaims":{"age_over_18":true}}
message        : 2026-02-23T10:30:00Z.{"presentationId":"req_abc123","verified":true,"status":"VERIFIED","verifiedClaims":{"age_over_18":true}}
signature (b64): MAFeEgvWAwBxMVINoNccuiBd7rbgJW2CzXMyvq3olyc=
```

**FROZEN** — computed in ticket 04 (`hmacSign(message, callbackSecret)`,
`packages/server/src/__tests__/hmac.test.ts`) and asserted verbatim there. This value must
never change without a coordinated contract bump in both repos — `x401-zetrix-java` must
reproduce the same `signature (b64)` from the same `message`/`callbackSecret`.

## 6. Error codes (two enums)

Each side has its own enum. Both are part of the contract and must stay byte-identical with
their Java counterparts.

**Part A — server (`X401ErrorCode`):**

`OID4VP_UNAVAILABLE`, `REQUEST_CREATE_FAILED`, `MALFORMED_PROOF_RESPONSE`, `BAD_SIGNATURE`,
`STALE_TIMESTAMP`, `SESSION_MISMATCH`, `PROOF_NOT_VERIFIED`.

**Part B — client (`X401WalletErrorCode`):**

`OID4VP_UNAVAILABLE`, `MALFORMED_PROOF_REQUEST`, `DEFINITION_FETCH_FAILED`, `VP_BUILD_FAILED`,
`SIGN_FAILED`, `SUBMIT_FAILED`.

---

# x401 version 2 (DRAFT)

> **Status: DRAFT for review.** Becomes LOCKED, like §1 to §6, once the open points in §15 are
> agreed. Field names are **camelCase**, as in the SDK and as AVG returns them. The challenge
> shape and the proof check belong to AVG (Agent Verification Gateway); this contract repeats
> them only where an SDK has to produce or check exact bytes.

## 7. Parties and flow

| Party | Role in v2 |
|---|---|
| **Agent** (client SDK; the wallet signs) | Calls the service's tools, answers a challenge with a VP and a proof of key possession, then calls again with a proof token. **Never calls AVG.** |
| **Service** (server SDK) | Gets a challenge from AVG, sends it to the agent, forwards the agent's answer to AVG, checks the signed verdict, issues and checks proof tokens. |
| **AVG** | Creates and stores the challenge (`POST /v1/challenge`), checks the agent's proofs and returns a signed verdict (`POST /v1/verify`). Called only by the service backend. |

One flow for every tier:

1. The agent calls a tool. Every call carries an action id (§12.2).
2. If the call needs a check and the agent has no valid proof token, the service gets a challenge
   from AVG and answers **`401` with `PROOF-REQUEST`** (§8). This is not an error: the agent must prove first.
3. The agent POSTs its VP, its proof of key possession and the challenge id to the service's
   **proof endpoint** (§10). Never with the tool call, never to AVG.
4. The service forwards them to AVG `/v1/verify` and checks the signed verdict (§10.4).
5. ALLOW: the service answers with a **proof token** and how long it lasts (§11). DENY: it refuses with the reason (§10.3).
6. The agent calls the tool again with **`PROOF-RESPONSE`** holding the proof token (§12).
7. The service checks its own token. It does not call AVG again.

## 8. `PROOF-REQUEST` v2 (service → agent, on `401`)

### 8.1 Encoding

Same transport as v1 (§2): status `401`, reason phrase `Proof Required`, header `PROOF-REQUEST`
whose value is **base64url (no padding) of the UTF-8 JSON** below. The same JSON object is also the
response body.

The v2 proof request is **unsigned**: unlike v1 (§4) it carries no HMAC and no signature. The agent
trusts it only after the checks in §8.3; the proof binds to it through the challenge hash (§9.1).

```json
{
  "x401Version": 2,
  "challenge": { /* the challenge object EXACTLY as AVG POST /v1/challenge returned it */ },
  "proofEndpoint": "https://api.example-service.test/x401/proof"
}
```

| Field | Type | Rule |
|---|---|---|
| `x401Version` | integer | Always `2`. |
| `challenge` | object | AVG's challenge, **unchanged**: every member AVG returned, including the ones that are `null`, with the same values. Neither the service nor the agent may add, remove or change a member. Key order is free (the hash is order-independent, §9.1). |
| `proofEndpoint` | string | Absolute `https://` URL of the service's proof endpoint, on the same domain as the service's verified endpoints. **No AVG address** appears anywhere in the proof request. |

### 8.2 The challenge (as AVG returns it)

The agent reads these members. Unknown members are kept and hashed like the rest.

| Member | Type | Meaning |
|---|---|---|
| `challengeId` | string | One-time id. Repeated in the proof POST and in `PROOF-RESPONSE`. |
| `nonce` | string | At least 128 random bits. |
| `createdAt`, `expiresAt` | string | ISO 8601 UTC. A challenge lives 5 minutes and works for one check. |
| `tier` | integer | `0` to `4`. Tier 0 is Request 1; Tier 1 to 4 is Request 2. |
| `actionId` | string \| null | The action id of the call (Tier 1 to 4); `null` for Tier 0. |
| `credentials` | array | In order: the Agent Cert accepted (levels, template, issuer, accepted ID issuers); the Identity VC (only if the tier needs one); the PolicyVC (Tier 1 to 4). |
| `requestedClaims` | string[] | Claim names. A Verified agent always shares its five Agent Cert claims. |
| `service` | object | `{ name, did }`: the service's name and did:zid. |
| `amount` | object \| null | Tier 3 and 4 spend calls: `{ valued: true, value, currency }` or `{ valued: false }`. |
| `destination` | string \| null | Tier 4, when the tool has one. |
| `ageCheck` | object \| null | `{ claim: "dob", predicate: "ageOver", value: N, cutoffDate }`. |

### 8.3 What the agent checks before it answers

Before any consent or signature, and with nothing sent on failure:

- `proofEndpoint` is `https://` and on the domain of the service's verified endpoints
  (else `PROOF_ENDPOINT_NOT_VERIFIED`);
- the challenge fits the service's agent card from the Zetrix Registry: the card is `Listed` and for
  `challenge.service.did`, and lists the called tool under a tier (else `SERVICE_NOT_LISTED`); the
  challenge's tier is that tool's tier, and its Agent Cert levels, ID issuers, Identity VC (ID types,
  issuing countries), `requestedClaims` and `ageCheck` are within that tier's settings on the card, the
  Agent Cert claims and the claims a tier claim brings counted as allowed (else `CLAIMS_OVER_CEILING`);
- `expiresAt` has not passed;
- for a Tier 1 to 4 call, `challenge.actionId` is the action id of the call the agent made, and
  `amount` and `destination` are the ones of that call.

### 8.4 Telling v1 from v2

- `x401Version` is `2`: version 2 (this part).
- `x401Version` is absent: version 1 (§2).
- `x401Version` is anything else: the agent refuses it as malformed (`MALFORMED_PROOF_REQUEST`).

## 9. Challenge hash and proof of key possession

### 9.1 Challenge hash

```
hash = lowercase hex( SHA-256( UTF-8( RFC 8785 JCS( challenge ) ) ) )
```

- `challenge` is the object from §8, as received. JCS sorts keys at every level, so the hash does
  not depend on key order or spacing.
- Non-ASCII text is written as raw UTF-8, not `\u` escapes (RFC 8785). Lone surrogates are refused.
- A challenge holds only strings, whole numbers, booleans, `null`, arrays and objects.
- AVG hashes **its own stored copy** the same way and compares. A changed challenge gives
  `CHALLENGE_MISMATCH`.

### 9.2 Proof of key possession (`proof`)

A **compact JWS**, signed with the Ed25519 key of the agent's DID:

| Part | Value |
|---|---|
| Header | Exactly `{"alg":"EdDSA","typ":"JWT"}` |
| Payload | `{"challenge":"<hash from §9.1>","holder":"<agent DID>"}` |
| Signed bytes | ASCII of `base64url(header) + "." + base64url(payload)` |
| Signature | Ed25519, 64 bytes |

- **The SDK sends the signature part as base64url of the 64 raw bytes** (86 characters, standard JWS).
- A verifier also accepts the two forms the Zetrix wallet produces: base64url of the 128-character
  hex text of the signature (171 characters), and the 128 hex characters themselves.
- The service never re-encodes or rebuilds `proof`: it forwards the string unchanged (§10.2).
- The signature is made in the wallet (Wallet BE and HSM). The client SDK builds the hash and the
  payload and hands the signing input to its signer.

### 9.3 Holder key and DID

| Value | Form |
|---|---|
| `holderPublicKey` | `"b001"` + 64 hex (the raw Ed25519 key) + 8 hex checksum = 76 characters. Checksum = first 4 bytes of `SHA-256(SHA-256(0xb0 0x01 ‖ rawKey))`. |
| Agent DID | `did:zid:` + the 64 hex characters of the raw key, lowercase. |

AVG refuses a proof whose `holder` is not the DID of `holderPublicKey`, or whose VP holder is a
different DID (`PROOF_INVALID`).

## 10. Proof POST (agent → `proofEndpoint`)

### 10.1 Request

`POST <proofEndpoint>`, `Content-Type: application/json`:

```json
{
  "challengeId": "<challenge.challengeId>",
  "presentation": { /* the VP: a JSON object, or a compact JWT holding one */ },
  "proof": "<compact JWS from §9.2>",
  "holderPublicKey": "b001…"
}
```

| Field | Rule |
|---|---|
| `challengeId` | The id of the challenge being answered. |
| `presentation` | The one VP the wallet built for this challenge: the Agent Cert, the Identity VC when the challenge lists one, the PolicyVC on Request 2, and for an age check a top-level `rangeProof` (format set by AVG). Default claims, shared every time with no owner consent: a Verified Agent Cert shows all 5 Agent Cert claims (`agentName`, `ownerVerified`, `evidenceProvider`, `evidenceAssuranceLevel`, `evidenceDate`), even when the challenge names fewer; a Basic Agent Cert shows `agentName` only. Identity VC claims are shown only when the challenge asks for them and the owner consents. `evidenceAssuranceLevel` and `evidenceDate` never count against the service's claim limit. |
| `proof` | §9.2. |
| `holderPublicKey` | §9.3. |

These are exactly the fields of AVG `POST /v1/verify`.

### 10.2 What the service does

1. Checks that `challengeId` is a challenge **it** issued and that is still pending. Else `404 PROOF_REQUEST_NOT_FOUND`.
2. Forwards the four fields to AVG `/v1/verify` **unchanged**, with its API key (Hosted AVG) or without one (Local AVG). It must not
   rebuild `presentation` or `proof`; it should send the received JSON as it came.
3. Checks the signed verdict (§10.4) and, on ALLOW, its own rules for the call (§10.5).
4. Answers the agent (§10.3).

### 10.3 Responses to the agent

Every v2 response body carries `"x401Version": 2`. A refusal has the form:

```json
{ "x401Version": 2, "code": "<CODE>", "message": "<text>", "challengeId": "<id>", "missingClaims": ["..."], "detail": "<DETAIL>" }
```

`challengeId` is present whenever the request named one. `missingClaims` is present only with `MISSING_CLAIMS`. `retryAfterSec` is present with `503` when AVG gave a delay, together with the `Retry-After` header. `detail` is present only with `POLICY_BLOCKED` (§10.5).

| Situation | Status | Body | What the agent does next |
|---|---|---|---|
| ALLOW, and the service's own checks pass | `200` | `{ x401Version: 2, challengeId, proofToken, expiresIn }` (§11) | Calls the tool again with `PROOF-RESPONSE` (§12). |
| AVG DENY | `403` | `code` = AVG's reason code (`UNTRUSTED_ISSUER`, `CREDENTIAL_EXPIRED`, `CREDENTIAL_REVOKED`, `CREDENTIAL_TYPE_MISMATCH`, `ID_ISSUER_NOT_ACCEPTED`, `MISSING_CLAIMS`, `CLAIMS_NOT_ALLOWED`, `CREDENTIAL_OWNER_MISMATCH`, `NO_VALID_IDENTITY_VC`, `NO_VALID_POLICY_VC`) | Stops and tells the owner. The challenge is used up. |
| ALLOW, but the call is outside the owner's PolicyVC terms | `403` | `POLICY_BLOCKED` with a `detail`, or `POLICY_LIMIT_EXCEEDED` (§10.5) | Stops and tells the owner. |
| AVG `400 CHALLENGE_MISMATCH` or `400 PROOF_INVALID` | `400` | same code | The proof is not a valid answer to this challenge. The challenge stays open, and AVG closes it after the fifth failure. The SDK does not retry on its own. |
| Bad body (missing or unusable field) | `400` | `INVALID_REQUEST` | Bug on the agent side. Does not retry. |
| Unknown challenge; AVG `404`, `410 PROOF_REQUEST_EXPIRED` or `422 PROOF_REQUEST_ALREADY_USED` | `404` / `410` / `422` | `PROOF_REQUEST_NOT_FOUND` / `PROOF_REQUEST_EXPIRED` / `PROOF_REQUEST_ALREADY_USED` | Calls the tool again for a new challenge, **with the same action id**. |
| AVG `503 VERIFIER_UNAVAILABLE` | `503` + `Retry-After` | `VERIFIER_UNAVAILABLE`, `retryAfterSec` | May POST the same answer again after the delay, if the challenge has not expired. |
| AVG cannot be reached, times out, refuses the service's key, or answers any other `5xx` (for example `503 VERDICT_SIGNING_UNAVAILABLE`) | `503` | `AVG_UNAVAILABLE` | Fails. Tries again later. The challenge stays open. |
| The verdict is missing, cannot be checked (for example AVG's keys cannot be read after AVG answered), or does not pass §10.4 | `502` | `VERDICT_INVALID` | The challenge is used up. The agent may call the tool again, with the same action id, for a new challenge. |

Once AVG has answered `200`, the challenge is used up, whatever the service decides after that. The service reads
what it needs for the verdict (AVG's keys and, for Tier 1 to 4, its tool on the card) **before** it sends the proof
to AVG, so a failure there is a `503` that leaves the challenge open. An AVG DENY is always `403`, whatever its reason.

### 10.4 Verdict checks (server SDK, fail closed)

AVG answers `200 { decision, reason, challengeId, verdict }`. The service relies only on the signed
`verdict` (compact JWS), never on the plain fields:

1. The signature is ES256, by a key from AVG's `/.well-known/jwks.json` (picked by `kid`), and `typ` is `avg-verdict+jwt`.
2. `iss` is the configured AVG, `aud` is this service's id, and `exp` has not passed.
3. `jti` and `challengeId` are the challenge that was POSTed; `actionId` and `tier` are the challenge's.
4. `decision` (`ALLOW` / `DENY`) and `reason` come from the payload.

Any failure gives `VERDICT_INVALID`. On ALLOW the payload also gives the agent and the PolicyVC terms
the service needs: `agentDid`, `ownerDid`, `credentialLevel`, `idIssuer`, `claims` (grouped by credential),
`results` (one entry per credential), `policyTerms` and `serviceVersion` (Tier 1 to 4).

### 10.5 The service's own checks on ALLOW (Tier 1 to 4)

The service is the final check. AVG passes the PolicyVC terms through without judging them:

- `policyTerms` can be read: JSON text of a list of `{ tool, endpoint, enable, policy }`.
- The tool is enabled in `policyTerms`.
- Every owner setting the tool has on the service's agent card (`ownerSettings`) is present and of the
  type the card gives it: number, boolean, one of the options, several distinct options, text, a list of
  text within its `maxItems`, or a real calendar date `YYYY-MM-DD`. Settings the card does not list are ignored.

A failure of these gives `403 POLICY_BLOCKED`, with a `detail` that says which. It is one code for the
owner's block, whether the wallet stops the call before it signs or the service stops it here;
`POLICY_LIMIT_EXCEEDED` stays separate, for limits the service counts:

| `detail` | Meaning |
|---|---|
| `TOOL_NOT_ENABLED` | The tool is not in the terms, or `enable` is not `true`. |
| `SETTING_MISSING` | A setting has no value (absent or `null`). |
| `SETTING_WRONG_TYPE` | A setting's value is not of the card's type. |
| `TERMS_UNREADABLE` | `policyTerms` is absent, not JSON, not a list, or a tool's `policy` is not an object. |

Then:

- Limits the service counts itself (for example a daily amount, per agent and calendar day) are not
  exceeded. Else `POLICY_LIMIT_EXCEEDED`. This can also be checked when the tool runs (§12.4).

## 11. Proof token

Issued by the service through the SDK, only after an ALLOW that passes §10.5.

| | Tier 0 | Tier 1 to 4 |
|---|---|---|
| Use | Reusable until it expires, for **Tier 0 tools only**. Never allows a Tier 1 to 4 tool. | **Single use.** |
| Lifetime | Default 900 s. A service may set 300 to 1800 s. | 120 s. A new challenge for every call. |
| Bound to | The agent DID from the verdict. | The agent DID, the action id, and the call that was checked: tool, amount and destination. |

- `proofToken` is **opaque** to the agent: printable ASCII, at most 512 characters. Its format is the service's choice.
- It is a **bearer** token: "bound to" means the service only accepts it for that agent's checked call, not that
  the caller proves the agent key again. Whoever holds it can use it until it expires, so it travels only over
  TLS (HTTPS only) and is never logged in full.
- `expiresIn` is an integer number of **seconds**.
- The service checks its own token store. It does not call AVG.

## 12. `PROOF-RESPONSE` v2 (agent → service, on the repeated tool call)

### 12.1 Encoding

Header `PROOF-RESPONSE`, value = base64url (no padding) of the UTF-8 JSON:

```json
{ "x401Version": 2, "challengeId": "<challenge.challengeId>", "proofToken": "<from §10.3>" }
```

No HMAC and no timestamp: the token is checked against the service's own store.

### 12.2 Action id header

Every tool call carries the wallet's action id (a UUID, new for each tool call) in the request
header **`X401-ACTION-ID`** (name configurable, like the other headers), on **every tier**. The service
uses it to ask AVG for a Tier 1 to 4 challenge (Tier 0 challenges carry none), and to match the proof
token to the call. The repeated call after a proof uses **the same** action id.

- A call without one, or with one that is not a UUID: `400 ACTION_ID_MISSING`.
- UUIDs are case-insensitive (RFC 9562, which writes them in lower case). The service turns the action id
  into lower case itself, before it sends it to AVG and before every comparison, so `3F2A…` and `3f2a…`
  are the same action. It does not rely on AVG to do this.
- Each action id runs at most **once per agent**. A call with an action id that has already run:
  `409 ACTION_ID_REUSED`, checked before a new challenge is asked for and again when the token is used.

### 12.3 Token check (server SDK, fail closed)

The token must exist, must not have expired, must not have been used (Tier 1 to 4), and must belong to
`challengeId`. For Tier 1 to 4, the call's action id, tool, amount and destination must also be the
ones that were checked. Any failure gives:

`401` with body `{ "x401Version": 2, "code": "PROOF_TOKEN_INVALID", "message": "…" }`

The agent then starts again from step 1 of §7: it calls the tool again without `PROOF-RESPONSE`,
with the same action id, and gets a new challenge. A `PROOF-RESPONSE` that cannot be decoded is
`MALFORMED_PROOF_RESPONSE`.

### 12.4 Refusals when the tool runs

| Code | Status | Meaning |
|---|---|---|
| `TOOL_NOT_LISTED` | `403` | The tool is not on the service's tool list (its agent card), or is a recovery tool. No challenge is made. |
| `REGISTRY_UNAVAILABLE` | `503` | The service's tool list cannot be read from the Registry. Fail closed: no challenge is made. |
| `ACTION_ID_MISSING` / `ACTION_ID_REUSED` | `400` / `409` | §12.2. |
| `INVALID_REQUEST` | `400` | Tier 3 and 4: the call amount is not `{ "valued": false }` or `{ "value": "<decimal as text>", "currency": "<2 to 10 capital letters or digits>" }`; Tier 4: the destination is not text of 1 to 200 characters. Checked before AVG is asked, and again when the token is used. |
| `AVG_UNAVAILABLE` / `CHALLENGE_CREATE_FAILED` | `503` / `502` | AVG could not make the challenge (down, late, `429` or `503`), or refused it. |
| `POLICY_LIMIT_EXCEEDED` | `403` | The call would go over a limit the service counts from the PolicyVC terms. The agent tells the owner. |

## 13. Error codes (v2)

The v1 enums of §6 are unchanged and stay locked. Version 2 codes are a **separate** enum, so a v1
integration sees no new values. The wire codes in §10.3 and §12 are part of the contract.

**Part A, server (`X401V2ErrorCode`, separate from the v1 `X401ErrorCode`):**

| Code | Status | Code | Status |
|---|---|---|---|
| `TOOL_NOT_LISTED` | `403` | `PROOF_REQUEST_NOT_FOUND` | `404` |
| `ACTION_ID_MISSING` | `400` | `PROOF_REQUEST_EXPIRED` | `410` |
| `ACTION_ID_REUSED` | `409` | `PROOF_REQUEST_ALREADY_USED` | `422` |
| `REGISTRY_UNAVAILABLE` | `503` | `CHALLENGE_MISMATCH` | `400` |
| `AVG_UNAVAILABLE` | `503` | `PROOF_INVALID` | `400` |
| `CHALLENGE_CREATE_FAILED` | `502` | `VERIFIER_UNAVAILABLE` | `503` |
| `MALFORMED_PROOF_RESPONSE` | `400` | `VERDICT_INVALID` | `502` |
| `PROOF_TOKEN_INVALID` | `401` | `POLICY_BLOCKED` (+ `detail`) | `403` |
| `INVALID_REQUEST` | `400` | `POLICY_LIMIT_EXCEEDED` | `403` |

AVG's DENY reasons (§10.3) are passed to the agent unchanged, with status `403`.

**Part B, client (`X401WalletErrorCode`), new in v2:**

`SERVICE_NOT_LISTED`, `CLAIMS_OVER_CEILING`, `PROOF_ENDPOINT_NOT_VERIFIED`, `CHALLENGE_EXPIRED`,
`PROOF_POST_FAILED`, `PROOF_DENIED`, `PROOF_TOKEN_INVALID`.

`MALFORMED_PROOF_REQUEST`, `VP_BUILD_FAILED` and `SIGN_FAILED` are reused from v1.
`PROOF_DENIED` carries the service's `code` (the AVG reason) and `missingClaims`.

## 14. Shared test vectors (v2)

**FROZEN**: `docs/vectors/x401-v2-vectors.json`. Every value is recomputed and asserted in
`packages/integration/src/x401-v2-vectors.test.ts`.

| Group | What it fixes |
|---|---|
| `holder` | A **test** key (seed = SHA-256 of a fixed text, never a real key): raw key, `holderPublicKey`, agent DID, and the same key as a Zetrix `priv…` string for the Java SDK and wallet tests. |
| `challengeHash` | Four vectors copied unchanged from AVG's own challenge-hash vectors (`tier0-minimal`, `tier4-amount-destination`, `non-ascii-text`, `escaped-characters`): the challenge, its JCS text, and its SHA-256. |
| `proof` | For `tier0-minimal` and `tier4-amount-destination`: header, payload, signing input, signature, the `proof` in standard form, and the wallet form. Ed25519 is deterministic, so these are exact. |
| `proofRequest`, `proofResponse`, `proofPost` | Example header values and the proof POST body. A parser must not depend on the exact `proofRequest` bytes; decoding them and hashing the challenge must give the `challengeHash` value. |

The vectors were also checked with AVG's own code (`hashChallenge`, the JWS check, the holder key
check, and the `/v1/verify` body reader): all pass. Any change needs a coordinated contract bump with AVG,
the wallet and both SDKs.

## 15. Open points (to confirm before LOCKED)

| # | Point | Proposed here |
|---|---|---|
| 1 | HTTP status and body of the proof endpoint for each AVG answer. | §10.3 |
| 2 | The age range proof. AVG checks it **by default**; how it is bound is AVG's own rule. | Not part of this contract. `presentation` carries it as AVG defines. |

Already settled, recorded here so they are not reopened:

- Field names are camelCase, and `PROOF-REQUEST` carries the challenge nested and unchanged
  (§8.1), so the agent can hash it exactly as AVG issued it.
- The action id request header is `X401-ACTION-ID` (§12.2). The x401 client sends it on
  every tool call (client 0.3.0 and later; client 0.2.x does not send it).
- The action id is made by the wallet for **every** tool call, Tier 0 included. The service refuses a call
  without one and runs each one at most once per agent; AVG takes it on Tier 1 to 4 challenges only, so a
  Tier 0 challenge carries none (§12.2).
- When the owner's terms block a call, the service answers `POLICY_BLOCKED` with a `detail` (§10.5):
  one code for the wallet and the service, rather than new codes per case. `POLICY_LIMIT_EXCEEDED` stays
  separate.
- The proof token is a **bearer** token (§11): the service records it for the agent DID and the action
  id, and for the checked call (tool, amount, destination); the repeated call carries no new signature.
- JCS (§9.1) needs no library: `canonicalize` 5.x needs Node 20+ (`String.prototype.isWellFormed`),
  so client 0.3.0 has its own RFC 8785 implementation for what a challenge holds, runs on Node 18+,
  and is checked against every `challengeHash` vector (§14). The packages keep `engines` at Node 18+.
- The service reads its tools and their tiers from its own agent card in the Zetrix Registry, as AVG
  does, and fails closed when it cannot.
- Version 2 is in the JavaScript SDK only for now. The Java SDK is out of scope, so §7 to §15 are
  not yet mirrored in `x401-zetrix-java`; the shared vectors (§14) are ready for when it is.
