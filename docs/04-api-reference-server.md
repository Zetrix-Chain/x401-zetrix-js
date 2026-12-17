# API reference — Part A (server, `x401-zetrix-server`)

> Cross-references: §05 for the client API, §06 for configuration, §07 for a worked example,
> §08 for the wire contract.
> The signatures below are the frozen public surface, implemented and covered by tests.

## Facade — `X401Verifier`

```ts
class X401Verifier {
  constructor(cfg: X401Config);

  /** Create a verification request + build the 401 challenge in one call. */
  challenge(req: CredentialRequirements, stateId?: string): Promise<ProofRequest>;

  /** Detect a PROOF-RESPONSE on the incoming request headers. */
  hasProofResponse(headers: Record<string, string | string[] | undefined>): boolean;

  /** Verify a PROOF-RESPONSE header against the expected request id. */
  verify(proofResponseHeader: string, expectedRequestId: string): ProofVerdict;
}
```

## OID4VP client — `Oid4vpClient`

`POST /v1/verification/request` — Bearer API key; body
`{ requirements, callbackUrl: null, stateId?, expirationMinutes }`.

```ts
interface CreateVerificationRequestOpts {
  stateId?: string;
  clientMetadata?: Record<string, unknown>;
}

class Oid4vpClient {
  constructor(cfg: ResolvedX401Config);
  createVerificationRequest(
    req: CredentialRequirements,
    opts?: CreateVerificationRequestOpts,
  ): Promise<VerificationData>;
}
```

- Uses global `fetch` (Node 18+), adds the Bearer header.
- Non-2xx → `X401Error(REQUEST_CREATE_FAILED)`; transport failure → `X401Error(OID4VP_UNAVAILABLE)`.
- **Backend response shape (OID4VP verifier backend):** the response is wrapped in
  `ResponseWrapper` (`{ object, … }`). The client unwraps `.object` and maps
  `CreateVerificationResponseDto` → `VerificationData` (`presentationId`→`requestId`;
  `requestUri` = `${oid4vpBaseUrl}/v1/presentation/${presentationId}`; `nonce`, `expiresAt`).

## Challenge builder

```ts
function buildProofChallenge(vd: VerificationData, req: CredentialRequirements): ProofRequest;

interface ProofRequest {
  headerValue: string;          // base64url(UTF-8 JSON) for the PROOF-REQUEST header
  body: ProofRequestBody;       // { verification_data, credential_requirements, request_id, nonce, request_uri }
  toHttp401(): Http401Like;     // { status: 401, headers, body? }
}
```

## Parse & verify

```ts
function parseProofResponse(header: string): ProofResponse;

function verifyProofResponse(
  pr: ProofResponse,
  expectedRequestId: string,
  cfg: ResolvedX401Config,
): ProofVerdict;

interface ProofVerdict {
  allowed: boolean;
  status: string;
  claims?: VerifiedClaims;
  errorCode?: string;
  errorMessage?: string;
}
```

Verification runs in the fail-closed order defined in §08.4: HMAC → freshness → session
binding → status.

## HMAC helpers

```ts
function hmacSign(message: string, secret: string): string;                        // base64 HMAC-SHA256
function hmacVerify(message: string, signatureB64: string, secret: string): boolean; // timing-safe
```

The message is `timestamp + "." + payload` (see §08.4). Comparison uses
`crypto.timingSafeEqual`.

## Web adapters

```ts
// Express (express = optional peer dep)
function requireProof(verifier: X401Verifier, req: CredentialRequirements): RequestHandler;

// Fastify (fastify = optional peer dep)
interface X401PluginOptions { verifier: X401Verifier; requirements: CredentialRequirements }
const x401Plugin: FastifyPluginAsyncLike<X401PluginOptions>;

// Framework-agnostic
function handleChallenge(v: X401Verifier, req: CredentialRequirements): Promise<Http401Like>;
function handleVerify(v: X401Verifier, header: string, expectedRequestId: string): ProofVerdict;
```

Adapter behaviour: no `PROOF-RESPONSE` → `401` + `PROOF-REQUEST`; present → verify → allow
(claims on `req.x401Claims`) or `403` + `PROOF-RESULT` error.

> The Express/Fastify adapters use minimal **structural** types instead of importing from
> `express`/`fastify`, so the SDK compiles even when neither peer dep is installed.

## Errors

```ts
enum X401ErrorCode {
  OID4VP_UNAVAILABLE       = "OID4VP_UNAVAILABLE",
  REQUEST_CREATE_FAILED    = "REQUEST_CREATE_FAILED",
  MALFORMED_PROOF_RESPONSE = "MALFORMED_PROOF_RESPONSE",
  BAD_SIGNATURE            = "BAD_SIGNATURE",
  STALE_TIMESTAMP          = "STALE_TIMESTAMP",
  SESSION_MISMATCH         = "SESSION_MISMATCH",
  PROOF_NOT_VERIFIED       = "PROOF_NOT_VERIFIED",
}

class X401Error extends Error {
  readonly code: X401ErrorCode;
  readonly cause?: unknown;
  constructor(code: X401ErrorCode, message?: string, cause?: unknown);
}

interface ProofResultError { code: string; message: string }  // rendered to the agent on reject
```

## Models

See [`packages/server/src/model.ts`](../packages/server/src/model.ts) for the full type
definitions: `CredentialRequirements`, `VerificationData`, `VerifiedClaims`,
`ProofRequest`, `ProofRequestBody`, `ProofResponse`, `ProofVerdict`, `ProofResultError`,
`Http401Like`.

## x401 v2 — `X401ServiceVerifier`

Version 2 (contract §7 to §15) is exported next to v1; nothing above changes. See §03 for the flow.

```ts
class X401ServiceVerifier {
  constructor(cfg: X401ServiceConfig, opts?: X401ServiceVerifierOptions);
  /** Every tool call: 401 + PROOF-REQUEST without a proof, or let through on a valid PROOF-RESPONSE. */
  handleCall(call: ToolCall): Promise<CallResult>;
  /** The proof endpoint: forward to AVG, check the verdict, issue a proof token. */
  handleProof(body: unknown): Promise<HttpReply>;
}

interface ToolCall {
  tool: string;                                   // name on the agent card
  headers: Record<string, string | string[] | undefined>;
  amount?: { value: string; currency: string } | { valued: false };  // Tier 3 and 4
  destination?: string;                           // Tier 4
  claims?: string[];
  serviceReference?: string;
}

type CallResult = { allowed: true; agent: AgentInfo } | { allowed: false; reply: HttpReply };
interface HttpReply { status: number; headers: Record<string, string>; body: unknown }

interface AgentInfo {
  agentDid: string; ownerDid?: string; credentialLevel?: string; idIssuer?: string;
  claims?: Record<string, unknown>;
  tier: 0 | 1 | 2 | 3 | 4; tool: string; actionId: string; challengeId: string;
  policy?: Record<string, unknown>;  // Tier 1-4: the owner's settings of this tool, checked against the card
  serviceVersion?: string;
}

interface X401ServiceVerifierOptions {
  stores?: { challenges?: ChallengeStore; tokens?: TokenStore; actions?: ActionLedger };  // default: in memory
  fetch?: typeof fetch;
  now?: () => number;
  checkPolicy?: (ctx: PolicyContext) => PolicyDecision | Promise<PolicyDecision>;  // ok: false → POLICY_LIMIT_EXCEEDED
  onAction?: (event: ActionEvent) => void | Promise<void>;  // action log; a throwing hook never changes the answer
  onProblem?: (event: ProblemEvent) => void;  // service-side problems with the detail the agent is not told
}

interface ProblemEvent { code: string; detail: string; challengeId?: string }
```

Neither method throws an `X401V2Error`: every refusal comes back as an `HttpReply` to send as it is. Error
messages to the agent are generic; why the Registry or AVG failed, or why a verdict was refused, goes to
`onProblem` only.

- `amount` must be `{ value, currency }` with `value` a **decimal number as text** (`"125.50"`, not `125.5`) and
  `currency` 2 to 10 capital letters or digits, or `{ valued: false }`. Anything else is `400 INVALID_REQUEST`.
- `agent.actionId` is the action id in lower case.
- The SDK counts no limits. `POLICY_LIMIT_EXCEEDED` comes only from `checkPolicy`: without the hook, limits
  such as a daily amount per agent are not enforced. The hook gets the owner's checked settings (`policy`),
  the agent, the tool and the amount, and counts from the service's own records.
- The proof token is a **bearer** token: keep it out of logs and send it only over TLS.

### Configuration — `X401ServiceConfig`

| Field | Default | Rule |
|---|---|---|
| `avgUrl` | required | https (http only on localhost). |
| `avgApiKey` | none | Hosted AVG key, from the environment or a secret manager. Leave out for a Local AVG. |
| `avgIssuer` | `avgUrl` | Expected verdict `iss`. |
| `audience` | required | Expected verdict `aud`: your service id, or the service name of a Local AVG. |
| `serviceDid` | required | Your `did:zid:` (64 hex). |
| `registryUrl` | required | Zetrix Registry base URL; your agent card is read by `serviceDid`. |
| `proofEndpoint` | required | Absolute https URL on your verified domain. |
| `tier0TokenTtlSec` | `900` | 300 to 1800. Tier 1 to 4 tokens always live 120 s. |
| `avgTimeoutMs` / `registryTimeoutMs` | `10000` / `5000` | |
| `registryCacheSec` | `60` | 0 to 3600; a failure is never cached. |
| `jwksCacheSec` | `300` | An unknown `kid` fetches the keys again once. |
| `actionRetentionSec` | `86400` | How long the in-memory ledger remembers an action id. |
| `actionIdHeader` | `X401-ACTION-ID` | Also `proofRequestHeader`, `proofResponseHeader` as in v1. |

### Stores

`ChallengeStore`, `TokenStore` (`get`, `take`) and `ActionLedger` (`claim`, `seen`) are async interfaces.
The in-memory ones (`InMemoryChallengeStore`, `InMemoryTokenStore`, `InMemoryActionLedger`) are for one
process. With more than one instance, supply shared stores where `take` and `claim` are atomic.

Each in-memory store keeps at most `maxEntries` (default 100000, `new InMemoryActionLedger(Date.now, { maxEntries })`);
when full, expired entries go first, then the oldest. A full ledger forgets its oldest action ids first, so size it
above the actions expected within `actionRetentionSec`. A challenge is kept at most one hour.

### Express

```ts
app.post("/x401/proof", express.json(), serviceProofEndpoint(verifier));
app.post("/v1/orders", express.json(),
  requireServiceProof(verifier, { tool: "PlaceOrder", amount: (req) => ({ value: String(req.body.total), currency: "MYR" }) }),
  (req, res) => res.json({ agent: req.x401Agent }));
```

### Errors — `X401V2ErrorCode`

A separate enum from the v1 `X401ErrorCode` (contract §13). `X401V2Error(code, message?, extra?)` carries
`status`; `errorReply(e)` builds the `{ x401Version: 2, code, message, challengeId?, missingClaims?,
retryAfterSec?, detail? }` body. `POLICY_BLOCKED` carries a `detail`: `TOOL_NOT_ENABLED`,
`SETTING_MISSING`, `SETTING_WRONG_TYPE` or `TERMS_UNREADABLE`.

Lower-level pieces are exported too: `parseCardPolicy` / `RegistryToolCatalog`, `checkPolicyTerms`,
`VerdictVerifier`, `encodeProofRequestV2` / `decodeProofResponseV2`.
