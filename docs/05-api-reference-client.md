# API reference — Part B (client, `x401-zetrix-client`)

> Cross-references: §04 for the server API, §06 for configuration, §07 for a worked example,
> §08 for the wire contract.
> The signatures below are the frozen public surface, implemented and covered by tests.

The client answers a `PROOF-REQUEST` and produces a `PROOF-RESPONSE`. It performs
**orchestration, not heavy crypto** — VP derivation and holder-binding signing are delegated
to injected dependencies. It does NOT verify the HMAC (that is Part A's job).

## Facade — `X401Wallet`

```ts
class X401Wallet {
  constructor(
    cfg: X401WalletConfig,
    deps: X401WalletDeps,  // { signer; vc?; submitAuth?; presentation? } — vc for v1, presentation for v2
  );

  /** One-shot: PROOF-REQUEST → PROOF-RESPONSE. */
  respondToChallenge(proofRequest: string | ProofRequest, holderDid: string): Promise<ProofResponse>;

  // Granular steps
  parseChallenge(header: string): ProofRequest;
  fetchDefinition(requestId: string): Promise<PresentationDefinition>;
  buildVp(def: PresentationDefinition, holderDid: string): Promise<Vp>;
  submit(def: PresentationDefinition, vp: Vp): Promise<ProofResponse>;
}
```

## Injected dependencies

Implemented by the consumer (e.g. the agentic-wallet-mcp). See §06.

```ts
// Holder-binding signer — over Wallet BE → softHSM (stable across the HSM cutover)
interface HolderSigner {
  sign(nonce: string): Promise<{ signBlob: string; publicKey: string }>;
}

// VP derivation — over the ZID/VC MCP vp_create
interface VcProofProvider {
  createVp(input: { credentialQuery: unknown; nonce: string; holderDid: string })
    : Promise<{
        vp: unknown;
        ed25519PublicKey: string;
        bbsPublicKey: string;
        // DIF PE submission ({ id, definition_id, descriptor_map }); the backend requires it
        // (SubmitPresentationReqDto.presentation_submission @NotNull). vp_create owns it.
        presentationSubmission: Record<string, unknown>;
      }>;
}

// Submit wallet-auth — the verifier's WalletAuthenticationFilter requires the holder to
// authenticate POST /submit with X-Wallet-Public-Key + X-Wallet-Signed-Data (an Ed25519
// signature over the holder's own Zetrix address). Optional: omit for backends/tests that
// do not require it. Failure → SIGN_FAILED.
type SubmitAuthProvider = () => Promise<{ publicKey: string; signedData: string }>;
```

## OID4VP wallet client — `Oid4vpWalletClient`

```ts
class Oid4vpWalletClient {
  constructor(cfg: Required<X401WalletConfig>);

  // GET /v1/presentation/{id}
  getPresentation(requestId: string): Promise<PresentationDefinition>;

  // POST /v1/presentation/submit  (+ ed25519_public_key, bbs_public_key)
  // submitAuth (when supplied) adds X-Wallet-Public-Key + X-Wallet-Signed-Data headers.
  submitPresentation(
    def: PresentationDefinition,
    vp: Vp,
    keys: { ed25519PublicKey: string; bbsPublicKey: string },
    submitAuth?: SubmitAuthProvider,
  ): Promise<ProofResponse>;
}

interface PresentationDefinition {
  requestId: string;
  credentialQuery: unknown;
  nonce: string;        // verifier nonce the holder-binding signature must cover
  responseUri: string;
  expiresAt?: string;   // informational; the live backend may omit it (not required to build/submit)
}
```

- A non-2xx submit throws `SUBMIT_FAILED` **with the backend response body included** (e.g. a
  wallet-auth rejection surfaces `... [WALLET_AUTH_MISSING_PUBLIC_KEY]`).

- Uses global `fetch` (Node 18+). Transport failure → `X401WalletError(OID4VP_UNAVAILABLE)`;
  non-2xx on fetch → `DEFINITION_FETCH_FAILED`; non-2xx on submit → `SUBMIT_FAILED`.
- **Backend response shape (OID4VP verifier backend):** every response is wrapped in
  `ResponseWrapper` (`{ object, … }`). `getPresentation` unwraps `.object` and maps the
  snake_case definition (`presentation_id`→`requestId`, `credential_query`→`credentialQuery`,
  `response_uri`→`responseUri`, `expires_at`→`expiresAt`). `submitPresentation` (sync-HMAC)
  takes the signed payload from `object.signed_result` and the HMAC/timestamp from the
  `X-Callback-Signature`/`X-Callback-Timestamp` headers.

## Parse challenge + build VP + package response

```ts
function parseProofRequest(header: string): ProofRequest;

interface ProofRequest {
  verificationData: { requestUri: string; nonce: string; expiresAt: string };
  credentialRequirements: Record<string, unknown>;
  requestId: string;
  requestUri: string;
  nonce: string;        // verifier nonce, bound into the derived proof
}

function buildVp(def: PresentationDefinition, holderDid: string, deps: {
  vc: VcProofProvider; signer: HolderSigner;
}): Promise<Vp>;        // vc.createVp(...) → holder-binding signer.sign(def.nonce) → assemble

function packageProofResponse(raw: {
  payloadJson: string; signature: string; timestamp: string;
}): ProofResponse;
```

- `parseProofRequest` malformed → `MALFORMED_PROOF_REQUEST`.
- `buildVp` VP derivation failure → `VP_BUILD_FAILED`; signing failure → `SIGN_FAILED`.
- `packageProofResponse` keeps `payloadJson` **verbatim** (never re-serialized) so the RS
  HMAC recomputes exactly — the construction is byte-identical to Part A (see §08.3).

## `Vp` and `ProofResponse`

```ts
interface Vp {
  vp: unknown;                 // opaque VP from the VcProofProvider
  ed25519PublicKey: string;
  bbsPublicKey: string;
  presentationSubmission: Record<string, unknown>;  // DIF PE submission → submit body
  holderBinding: { signBlob: string; publicKey: string };
}

interface ProofResponse {
  headerValue: string;   // base64url(UTF-8 JSON) — the PROOF-RESPONSE to replay to the RS
  payloadJson: string;   // verbatim signed payload
  signature: string;     // X-Callback-Signature (HMAC from OID4VP, sync mode)
  timestamp: string;     // X-Callback-Timestamp (ISO-8601 instant, verbatim — see §08.3)
  presentationId: string;
  verified: boolean;
  status: string;
}
```

## Errors

```ts
enum X401WalletErrorCode {
  OID4VP_UNAVAILABLE      = "OID4VP_UNAVAILABLE",
  MALFORMED_PROOF_REQUEST = "MALFORMED_PROOF_REQUEST",
  DEFINITION_FETCH_FAILED = "DEFINITION_FETCH_FAILED",
  VP_BUILD_FAILED         = "VP_BUILD_FAILED",
  SIGN_FAILED             = "SIGN_FAILED",
  SUBMIT_FAILED           = "SUBMIT_FAILED",
  // version 2 (see "x401 v2" below)
  PROOF_ENDPOINT_NOT_VERIFIED = "PROOF_ENDPOINT_NOT_VERIFIED",
  CHALLENGE_EXPIRED           = "CHALLENGE_EXPIRED",
  PROOF_POST_FAILED           = "PROOF_POST_FAILED",
  PROOF_DENIED                = "PROOF_DENIED",
  PROOF_TOKEN_INVALID         = "PROOF_TOKEN_INVALID",
}

class X401WalletError extends Error {
  readonly code: X401WalletErrorCode;
  readonly cause?: unknown;
  readonly info?: X401WalletErrorInfo;  // version 2 only
  constructor(code: X401WalletErrorCode, message?: string, cause?: unknown, info?: X401WalletErrorInfo);
}
```

## Models

See [`packages/client/src/model.ts`](../packages/client/src/model.ts) for the full type
definitions: `VerificationData`, `CredentialRequirements`, `ProofRequest`,
`PresentationDefinition`, `Vp`, `VerifiedResult`, `ProofResponse`.

## x401 v2 — service-verified flow

Version 2 (contract §7 to §15) is added next to version 1; nothing above changes when `flow` is left at its default.
The agent never calls AVG: it answers the service's `PROOF-REQUEST` at the service's proof endpoint, and gets a proof
token for the repeated tool call.

| `flow` | Answers | Needs |
|---|---|---|
| `"oid4vp"` (default) | version 1 only | `oid4vpBaseUrl` or `network`, `vc` |
| `"service-verified"` | version 2 only | `presentation` (no OID4VP URL) |
| `"auto"` | both, by the `PROOF-REQUEST`'s `x401Version` | both |

```ts
class X401Wallet {
  /** Either version, as `flow` allows. */
  answer(header: string, ctx: ServiceAnswerContext): Promise<{ version: 1; response: ProofResponse } | { version: 2; response: ServiceProofResponse }>;
  /** Version 2: check, make the VP, sign the proof, POST it, return the headers for the repeated call. */
  respondToServiceChallenge(header: string, ctx: ServiceAnswerContext): Promise<ServiceProofResponse>;
  /** A Tier 0 PROOF-RESPONSE still valid for this service and agent (send it with a new action id). */
  cachedServiceProof(key: { serviceDid: string; holderDid: string }): { challengeId: string; headers: Record<string, string> } | undefined;
  /** True for a tool call reply `401 { x401Version: 2, code: "PROOF_TOKEN_INVALID" }`. */
  isProofTokenRejected(status: number, body: unknown): boolean;
  /** Forget the kept Tier 0 token; returns the PROOF_TOKEN_INVALID error to report. */
  proofTokenRejected(key: { serviceDid: string; holderDid: string }): X401WalletError;
  /** A new action id (lower-case UUID). One per tool call; the repeated call and retries keep it. */
  newActionId(): string;
}

interface ServiceAnswerContext {
  holderDid: string;                     // did:zid: + 64 lower-case hex
  serviceDid: string;                    // the called service's DID (Service Cert / agent card); the challenge must name it
  serviceCard: unknown;                  // the service's agent card from the Zetrix Registry; the challenge is checked against it
  tool: string;                          // the tool the agent called: the challenge must be for its tier on the card
  verifiedEndpoints?: readonly string[]; // from the Service Cert; default: the card's zetrix.verifiedEndpoints
  call?: ServiceCall;                    // the tool call; required for Tier 1 to 4
}
interface ServiceCall {
  actionId: string;
  amount?: { value: string; currency: string } | { valued: false };  // Tier 3 and 4
  destination?: string;                                              // Tier 4
}
interface ServiceProofResponse {
  challengeId: string; tier: 0 | 1 | 2 | 3 | 4; serviceDid: string;
  expiresIn: number;                  // seconds: 900 for Tier 0, 120 for Tier 1 to 4
  headers: Record<string, string>;    // PROOF-RESPONSE, and X401-ACTION-ID when `call` was given
}

/** The wallet makes the VP (Agent Cert, and the PolicyVC when asked), bound to challenge.nonce. */
interface PresentationProvider {
  createPresentation(input: { challenge: Record<string, unknown>; holderDid: string; serviceDid: string }): Promise<unknown>;
}
```

### What the SDK does, and what the wallet does

| SDK (`respondToServiceChallenge`) | Wallet, before it calls the SDK |
|---|---|
| Reads the `PROOF-REQUEST` (§8.1, §8.4). | Reads the service's agent card from the Zetrix Registry and its Service Cert, and passes the card as `serviceCard` with the called `tool`. |
| Checks the challenge names the called service (`serviceDid`), the proof endpoint is `https` on the host (or a sub-domain) and port of a verified endpoint, and **checks the challenge against the service card** (§8.3): the card is `Listed`, is the challenge's service and lists the tool; the challenge's tier is the tool's, and its Agent Cert levels, ID issuers, Identity VC, requested claims and age check are within that tier's settings (`SERVICE_NOT_LISTED`, `CLAIMS_OVER_CEILING`). Then the challenge has not expired, and for Tier 1 to 4 the action id, amount and destination are the call's. Nothing is asked of the wallet, signed or sent if one fails. | Checks the Service Cert is valid and its subject is the challenge's `service.did`, the URL being called is one of the cert's verified endpoints, and gets the owner's consent. Passes that DID as `serviceDid` and that cert's endpoints as `verifiedEndpoints`. |
| Hashes the challenge (own RFC 8785 JCS, no dependency, Node 18) and asks the `HolderSigner` to sign the proof JWS (§9). The signature may come back as 128 hex characters or base64url of the 64 bytes; the SDK checks it against the holder key before sending. | Makes the VP (`PresentationProvider`) and signs (`HolderSigner`). The SDK never holds a key. |
| POSTs `{ challengeId, presentation, proof, holderPublicKey }` (§10.1): no redirects, `proofPostTimeoutMs` timeout, at most 64 KiB of reply read. | |
| Keeps a Tier 0 token in memory until it expires. Tier 1 to 4 tokens are single use and never kept. | Sends the returned `headers` on the repeated tool call. |

### Configuration (version 2)

| Field | Default | |
|---|---|---|
| `flow` | `"oid4vp"` | see above |
| `actionIdHeader` | `"X401-ACTION-ID"` | action id header name (§12.2) |
| `proofResponseHeader` | `"PROOF-RESPONSE"` | shared with version 1 |
| `proofPostTimeoutMs` | `15000` | proof endpoint POST timeout, whole milliseconds (1 to 2147483647) |

### Errors (version 2)

`X401WalletError.info` says what to do next (`next`), and carries the service's answer. It never holds the proof token.
Text from the service is bounded before it reaches the agent: `serviceCode`, `detail` and `missingClaims` only as short
tokens (`[A-Za-z0-9_.:-]`, at most 64 characters, at most 32 claims), the message without control characters and cut at
300 characters.

| Code | When | `info.next` |
|---|---|---|
| `MALFORMED_PROOF_REQUEST` | Unreadable `PROOF-REQUEST`, an unknown `x401Version`, a version the `flow` does not take, a challenge that cannot be hashed (§9.1), a `challengeId` that is not 1 to 128 of `[A-Za-z0-9_.:-]`, an `expiresAt` that is not ISO 8601 UTC, a challenge for another service, or one that is not for this call. Checked before the wallet is asked for a VP. | — |
| `SERVICE_NOT_LISTED` | The service card is not a Registry agent card, not `Listed`, for another service, or does not list the called tool under a tier. | `stop` |
| `CLAIMS_OVER_CEILING` | The challenge asks for more than the card allows for the tool's tier: another tier, an Agent Cert level, ID issuer, ID type or country the tier does not accept, an Identity VC on a tier without one, claims over the ceiling (`info.missingClaims`), or an age check the card does not set. | `stop` |
| `PROOF_ENDPOINT_NOT_VERIFIED` | The proof endpoint is not `https` on a verified endpoint's domain. | — |
| `CHALLENGE_EXPIRED` | Expired before answering, or the service answered `404` / `410` / `422`. | `new-challenge` (same action id) |
| `VP_BUILD_FAILED` | No `presentation` provider, it failed, or gave nothing. | — |
| `SIGN_FAILED` | The signer failed, its key is not the holder DID's, or the signature does not verify. | — |
| `PROOF_DENIED` | `403` (AVG DENY reason, `POLICY_BLOCKED` with `detail`, `POLICY_LIMIT_EXCEEDED`) or `400` (`PROOF_INVALID`, `CHALLENGE_MISMATCH`, `INVALID_REQUEST`). `info.serviceCode`, `missingClaims`, `detail`. | `stop`: tell the owner |
| `PROOF_POST_FAILED` | Network failure, timeout or `5xx` (`retryAfterSec` when given, at most 3600); `502 VERDICT_INVALID`; or a `200` that is not `x401Version` 2 for the posted challenge with a token of at most 512 printable characters and `expiresIn` of 1 to 1800 s. | `retry-later`, or `new-challenge` for `502` and a bad `200` |
| `PROOF_TOKEN_INVALID` | From `proofTokenRejected()`, after the tool call answered `401 PROOF_TOKEN_INVALID`. | `new-challenge` (same action id) |

### Lower-level pieces

`jcs`, `challengeHash`, `holderPublicKeyOf`, `holderDidOf`, `proofRequestVersion`, `parseProofRequestV2`,
`checkBeforeAnswer`, `proofSigningInput`, `buildProof`, `postProof`, `encodeProofResponseV2`, `newActionId`. All are
checked against `docs/vectors/x401-v2-vectors.json`.
