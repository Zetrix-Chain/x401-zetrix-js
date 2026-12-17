/**
 * x401-zetrix-server — public API (Part A, resource-server verifier).
 *
 * `X401Verifier` is the top-level facade; everything else is re-exported for
 * advanced/low-level use. See docs/04-api-reference-server.md.
 */

import { defineConfig } from "./config.js";
import type { ResolvedX401Config, X401Config } from "./config.js";
import { Oid4vpClient } from "./client.js";
import { buildProofChallenge } from "./challenge.js";
import { X401Error, X401ErrorCode } from "./errors.js";
import type { CredentialRequirements, ProofRequest, ProofVerdict } from "./model.js";
import type { ReplayGuard } from "./replay.js";
import { parseProofResponse, rejectedVerdict, verifyProofResponse } from "./verify.js";

/** Audit record emitted after each `verify()` call. Carries no secrets or claims. */
export interface VerifyAuditEvent {
  /** Whether the proof was accepted. */
  allowed: boolean;
  /** The `request_id` the proof was verified against. */
  requestId: string;
  /** The rejection error code, or `undefined` when allowed. */
  code?: string;
}

/** Optional collaborators for {@link X401Verifier} (dependencies, not config values). */
export interface X401VerifierOptions {
  /**
   * Opt-in replay guard. When supplied, a `request_id` that has already produced an
   * allowed verdict is rejected with `SESSION_MISMATCH`. Omit to disable replay
   * checking (no behaviour change). See {@link ReplayGuard} / `InMemoryReplayGuard`.
   */
  replayGuard?: ReplayGuard;
  /**
   * Opt-in audit hook, invoked once per `verify()` call that returns a verdict (i.e. not
   * when `verify()` rethrows an unexpected non-`X401Error`). Use it to record an audit
   * trail; the SDK itself logs nothing. A throwing hook never affects the verification
   * result. Never receives secrets or verified claims.
   */
  onVerify?: (event: VerifyAuditEvent) => void;
}

/**
 * Top-level facade: create the challenge and verify the retry.
 */
export class X401Verifier {
  private readonly cfg: ResolvedX401Config;
  private readonly client: Oid4vpClient;
  private readonly replayGuard?: ReplayGuard;
  private readonly onVerify?: (event: VerifyAuditEvent) => void;

  constructor(cfg: X401Config, opts?: X401VerifierOptions) {
    this.cfg = defineConfig(cfg);
    this.client = new Oid4vpClient(this.cfg);
    this.replayGuard = opts?.replayGuard;
    this.onVerify = opts?.onVerify;
  }

  /** Create a verification request + build the 401 challenge in one call. */
  async challenge(req: CredentialRequirements, stateId?: string): Promise<ProofRequest> {
    const vd = await this.client.createVerificationRequest(req, { stateId });
    return buildProofChallenge(vd, req, this.cfg.proofRequestHeader);
  }

  /** Detect a `PROOF-RESPONSE` on the incoming request headers (case-insensitive). */
  hasProofResponse(
    headers: Record<string, string | string[] | undefined>,
  ): boolean {
    return this.readProofResponse(headers) !== undefined;
  }

  /**
   * Read the `PROOF-RESPONSE` header value (case-insensitive) from an incoming
   * request's headers, or `undefined` if absent. If a framework supplies the header
   * as an array, the first value is returned.
   */
  readProofResponse(
    headers: Record<string, string | string[] | undefined>,
  ): string | undefined {
    const name = this.cfg.proofResponseHeader.toLowerCase();
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() !== name) {
        continue;
      }
      const first = Array.isArray(value) ? value[0] : value;
      // An empty (or array-of-empty) header means the caller has not presented a
      // proof yet — treat it as absent so the adapter issues a 401 challenge.
      if (first !== undefined && first !== "") {
        return first;
      }
    }
    return undefined;
  }

  /** Parse + verify a `PROOF-RESPONSE` header against the expected request id. Never throws. */
  verify(proofResponseHeader: string, expectedRequestId: string): ProofVerdict {
    let verdict: ProofVerdict;
    try {
      const pr = parseProofResponse(proofResponseHeader);
      verdict = verifyProofResponse(pr, expectedRequestId, this.cfg);
    } catch (err) {
      if (!(err instanceof X401Error)) {
        throw err;
      }
      verdict = rejectedVerdict(err);
    }

    // Replay guard: only consume the request_id once a proof is otherwise valid, so a
    // rejected attempt never burns a legitimate future proof for the same request_id.
    if (verdict.allowed && this.replayGuard && !this.replayGuard.checkAndRemember(expectedRequestId)) {
      verdict = rejectedVerdict(
        new X401Error(X401ErrorCode.SESSION_MISMATCH, "PROOF-RESPONSE request_id has already been used"),
      );
    }

    this.emitAudit(verdict, expectedRequestId);
    return verdict;
  }

  /** Emit the audit event, isolating a throwing hook from the verification result. */
  private emitAudit(verdict: ProofVerdict, requestId: string): void {
    if (!this.onVerify) {
      return;
    }
    try {
      this.onVerify({ allowed: verdict.allowed, requestId, code: verdict.errorCode });
    } catch {
      // An audit sink failure must never change the auth decision.
    }
  }
}

// ── Re-exports ────────────────────────────────────────────────────────────────
export {
  defineConfig,
  ZETRIX_OID4VP_URLS,
  DEFAULT_PROOF_REQUEST_HEADER,
  DEFAULT_PROOF_RESPONSE_HEADER,
  DEFAULT_PROOF_RESPONSE_TTL_SEC,
  DEFAULT_OID4VP_TIMEOUT_MS,
} from "./config.js";
export type { X401Config, ZetrixNetwork } from "./config.js";

export type {
  CredentialRequirements,
  VerificationData,
  VerifiedClaims,
  ProofRequest,
  ProofRequestBody,
  ProofResponse,
  ProofVerdict,
  ProofResultError,
  Http401Like,
} from "./model.js";

export { X401Error, X401ErrorCode } from "./errors.js";

export { Oid4vpClient } from "./client.js";
export type { CreateVerificationRequestOpts } from "./client.js";

export { buildProofChallenge } from "./challenge.js";

export {
  parseProofResponse,
  verifyProofResponse,
  hmacSign,
  hmacVerify,
} from "./verify.js";

// Web adapters. express/fastify are OPTIONAL peer deps — these use
// structural types so the SDK compiles without them installed.
export { requireProof } from "./web/express.js";
export type { RequestHandler, RequireProofOptions } from "./web/express.js";
export { x401Plugin } from "./web/fastify.js";
export type { X401PluginOptions, FastifyPluginAsyncLike } from "./web/fastify.js";
export { handleChallenge, handleVerify } from "./web/generic.js";

export { renderProofResult } from "./result.js";

export { InMemoryReplayGuard } from "./replay.js";
export type { ReplayGuard } from "./replay.js";

// ---- x401 v2: the one AVG flow (docs/08-wire-contract.md §7 to §15). Lives next to v1 (dual mode). ----
export { X401ServiceVerifier } from "./v2/service-verifier.js";
export type {
  ToolCall,
  CallResult,
  RequestHeaders,
  PolicyContext,
  PolicyDecision,
  ActionEvent,
  ProblemEvent,
  X401ServiceVerifierOptions,
} from "./v2/service-verifier.js";
export {
  defineServiceConfig,
  DEFAULT_ACTION_ID_HEADER,
  DEFAULT_TIER0_TOKEN_TTL_SEC,
  TIER0_TOKEN_TTL_RANGE,
  TIER_N_TOKEN_TTL_SEC,
} from "./v2/config.js";
export type { X401ServiceConfig, ResolvedServiceConfig } from "./v2/config.js";
export { X401V2Error, X401V2ErrorCode, statusOf as v2StatusOf, errorReply as v2ErrorReply } from "./v2/errors.js";
export type { HttpReply, V2ErrorBody, X401V2ErrorExtra, X401V2ErrorOptions, PolicyBlockedDetail } from "./v2/errors.js";
export { encodeProofRequestV2, decodeProofResponseV2 } from "./v2/headers.js";
export type { ProofRequestV2 } from "./v2/headers.js";
export { parseCardPolicy, RegistryToolCatalog } from "./v2/registry-card.js";
export type { CatalogTool, SettingSpec, SettingKind, Tier, ToolLookup } from "./v2/registry-card.js";
export { checkPolicyTerms } from "./v2/policy-check.js";
export type { PolicyCheck } from "./v2/policy-check.js";
export { VerdictVerifier } from "./v2/verdict.js";
export type { VerdictPayload } from "./v2/verdict.js";
export { InMemoryChallengeStore, InMemoryTokenStore, InMemoryActionLedger, DEFAULT_MAX_STORE_ENTRIES } from "./v2/stores.js";
export type {
  ChallengeStore,
  TokenStore,
  ActionLedger,
  ChallengeRecord,
  TokenRecord,
  AgentInfo,
  CallAmount,
  InMemoryStoreOptions,
} from "./v2/stores.js";
export { requireServiceProof, serviceProofEndpoint } from "./v2/express.js";
export type { RequireServiceProofOptions, ServiceRequestHandler } from "./v2/express.js";
