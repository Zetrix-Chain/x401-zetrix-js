/**
 * x401-zetrix-client — public API (Part B, wallet/holder).
 *
 * `X401Wallet` is the top-level facade; everything else is re-exported for advanced /
 * low-level use. See docs/05-api-reference-client.md.
 */

import { defineConfig } from "./config.js";
import type { ResolvedX401WalletConfig, X401WalletConfig } from "./config.js";
import { X401WalletError, X401WalletErrorCode } from "./errors.js";
import type { PresentationDefinition, ProofRequest, ProofResponse, Vp } from "./model.js";
import { Oid4vpWalletClient } from "./oid4vp-client.js";
import { parseProofRequest } from "./proof-response.js";
import type { HolderSigner, PresentationProvider, SubmitAuthProvider, VcProofProvider } from "./signer.js";
import { buildVp } from "./vp-builder.js";
import { checkBeforeAnswer } from "./v2/checks.js";
import { verifiedEndpointsOf } from "./v2/service-card.js";
import type { ServiceCall } from "./v2/checks.js";
import { buildProof } from "./v2/proof.js";
import { postProof } from "./v2/proof-post.js";
import { parseProofRequestV2, proofRequestVersion } from "./v2/proof-request.js";
import { encodeProofResponseV2, newActionId } from "./v2/proof-response.js";

/** Dependencies the wallet injects. `vc` is for the OID4VP flow; `presentation` for the service-verified flow. */
export interface X401WalletDeps {
  signer: HolderSigner;
  vc?: VcProofProvider;
  submitAuth?: SubmitAuthProvider;
  presentation?: PresentationProvider;
  /** for tests; defaults to global fetch */
  fetch?: typeof fetch;
  /** for tests; epoch ms */
  now?: () => number;
}

/** What the service-verified flow needs besides the PROOF-REQUEST. */
export interface ServiceAnswerContext {
  /** did:zid: + 64 lower-case hex of the agent's key */
  holderDid: string;
  /** The DID of the service the agent called (its Service Cert / agent card). The challenge must name it. */
  serviceDid: string;
  /** The service's agent card from the Zetrix Registry, as the wallet read it. The challenge is checked against it. */
  serviceCard: unknown;
  /** The tool the agent called: the challenge must be for that tool's tier in the card. */
  tool: string;
  /** The service's verified endpoints, from its Service Cert. Default: the card's `zetrix.verifiedEndpoints`. */
  verifiedEndpoints?: readonly string[];
  /** The tool call the challenge is for. Needed for Tier 1 to 4. */
  call?: ServiceCall;
}

/** The answer to send on the repeated tool call: put every entry of `headers` on it. */
export interface ServiceProofResponse {
  challengeId: string;
  tier: 0 | 1 | 2 | 3 | 4;
  serviceDid: string;
  /** seconds the token is valid */
  expiresIn: number;
  /** PROOF-RESPONSE, and the action id header when a call was given */
  headers: Record<string, string>;
}

/** The reply of {@link X401Wallet.answer}, by version. */
export type X401Answer = { version: 1; response: ProofResponse } | { version: 2; response: ServiceProofResponse };

/** The service starts the token's clock before its reply reaches the agent: stop reusing a Tier 0 token this much early. */
const TIER0_SAFETY_MS = 5_000;

interface CachedProof {
  challengeId: string;
  header: string;
  until: number;
}
const cacheKey = (k: { serviceDid: string; holderDid: string }): string => `${k.serviceDid}\n${k.holderDid}`;

/**
 * Top-level facade: turn a `PROOF-REQUEST` into a `PROOF-RESPONSE`, either in one shot
 * or step by step. Delegates VP derivation + holder-binding signing to injected deps.
 */
export class X401Wallet {
  private readonly cfg: ResolvedX401WalletConfig;
  private readonly client: Oid4vpWalletClient | undefined;
  private readonly deps: X401WalletDeps;
  private readonly tier0 = new Map<string, CachedProof>();

  constructor(cfg: X401WalletConfig, deps: X401WalletDeps) {
    this.cfg = defineConfig(cfg);
    this.client = this.cfg.oid4vpBaseUrl === "" ? undefined : new Oid4vpWalletClient(this.cfg);
    this.deps = deps;
  }

  private now(): number {
    return this.deps.now ? this.deps.now() : Date.now();
  }

  private oid4vp(): Oid4vpWalletClient {
    if (!this.client) throw new X401WalletError(X401WalletErrorCode.OID4VP_UNAVAILABLE, "no OID4VP verifier is configured");
    return this.client;
  }

  /**
   * Answer a PROOF-REQUEST of either version, as `flow` allows: "oid4vp" takes version 1 only,
   * "service-verified" version 2 only, "auto" both.
   */
  async answer(header: string, ctx: ServiceAnswerContext): Promise<X401Answer> {
    const version = proofRequestVersion(header);
    const allowed = this.cfg.flow === "auto" || (this.cfg.flow === "oid4vp" ? version === 1 : version === 2);
    if (!allowed) {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, `PROOF-REQUEST version ${version} is not accepted by the "${this.cfg.flow}" flow`);
    }
    if (version === 1) return { version: 1, response: await this.respondToChallenge(header, ctx.holderDid) };
    return { version: 2, response: await this.respondToServiceChallenge(header, ctx) };
  }

  /**
   * x401 v2: answer a service's PROOF-REQUEST (contract §7 to §12). Checks the request (§8.3), asks the wallet for
   * the VP, signs the proof, POSTs to the proof endpoint and returns the headers for the repeated tool call.
   * Nothing is signed or sent when a check fails. A Tier 0 token is kept for reuse ({@link cachedServiceProof}).
   */
  async respondToServiceChallenge(header: string, ctx: ServiceAnswerContext): Promise<ServiceProofResponse> {
    if (this.cfg.flow === "oid4vp") {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, 'the "oid4vp" flow does not answer version 2 PROOF-REQUESTs');
    }
    const req = parseProofRequestV2(header);
    if (typeof ctx.serviceDid !== "string" || ctx.serviceDid === "") {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, "the DID of the called service is required");
    }
    if (ctx.serviceCard === undefined || ctx.serviceCard === null) {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, "the service card (from the Zetrix Registry) is not given");
    }
    if (typeof ctx.tool !== "string" || ctx.tool.trim() === "") {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, "the called tool is not given");
    }
    checkBeforeAnswer(req, {
      verifiedEndpoints: ctx.verifiedEndpoints ?? verifiedEndpointsOf(ctx.serviceCard),
      serviceDid: ctx.serviceDid,
      card: { card: ctx.serviceCard, tool: ctx.tool },
      call: ctx.call,
      now: this.now(),
    });

    const provider = this.deps.presentation;
    if (!provider) throw new X401WalletError(X401WalletErrorCode.VP_BUILD_FAILED, "no presentation provider is configured");
    let presentation: unknown;
    try {
      presentation = await provider.createPresentation({ challenge: req.challenge, holderDid: ctx.holderDid, serviceDid: req.serviceDid });
    } catch (cause) {
      throw new X401WalletError(X401WalletErrorCode.VP_BUILD_FAILED, "the wallet could not make the presentation", cause);
    }
    if (presentation === null || presentation === undefined) {
      throw new X401WalletError(X401WalletErrorCode.VP_BUILD_FAILED, "the wallet gave no presentation");
    }

    const { proof, holderPublicKey } = await buildProof({ challenge: req.challenge, holderDid: ctx.holderDid, signer: this.deps.signer });
    const reply = await postProof(
      req.proofEndpoint,
      { challengeId: req.challengeId, presentation, proof, holderPublicKey },
      { fetch: this.deps.fetch ?? fetch, timeoutMs: this.cfg.proofPostTimeoutMs },
    );

    const value = encodeProofResponseV2(req.challengeId, reply.proofToken);
    if (req.tier === 0) {
      this.tier0.set(cacheKey({ serviceDid: req.serviceDid, holderDid: ctx.holderDid }), { challengeId: req.challengeId, header: value, until: this.now() + reply.expiresIn * 1000 - TIER0_SAFETY_MS });
    }
    const headers: Record<string, string> = { [this.cfg.proofResponseHeader]: value };
    if (ctx.call) headers[this.cfg.actionIdHeader] = ctx.call.actionId;
    return { challengeId: req.challengeId, tier: req.tier, serviceDid: req.serviceDid, expiresIn: reply.expiresIn, headers };
  }

  /** A Tier 0 PROOF-RESPONSE still valid for this service and agent, to send with a new action id. */
  cachedServiceProof(key: { serviceDid: string; holderDid: string }): { challengeId: string; headers: Record<string, string> } | undefined {
    const k = cacheKey(key);
    const hit = this.tier0.get(k);
    if (!hit) return undefined;
    if (this.now() >= hit.until) {
      this.tier0.delete(k);
      return undefined;
    }
    return { challengeId: hit.challengeId, headers: { [this.cfg.proofResponseHeader]: hit.header } };
  }

  /** True when a tool call's reply is the service refusing the proof token (§12.3). */
  isProofTokenRejected(status: number, body: unknown): boolean {
    return status === 401 && typeof body === "object" && body !== null && (body as Record<string, unknown>).x401Version === 2 && (body as Record<string, unknown>).code === "PROOF_TOKEN_INVALID";
  }

  /** Forget the kept Tier 0 token and give the error to report. The agent calls the tool again, same action id. */
  proofTokenRejected(key: { serviceDid: string; holderDid: string }): X401WalletError {
    this.tier0.delete(cacheKey(key));
    return new X401WalletError(X401WalletErrorCode.PROOF_TOKEN_INVALID, "The service refused the proof token; call the tool again for a new challenge", undefined, { next: "new-challenge" });
  }

  /** A new action id (lower-case UUID) for a tool call. */
  newActionId(): string {
    return newActionId();
  }

  /** One-shot: `PROOF-REQUEST` → `PROOF-RESPONSE`. */
  async respondToChallenge(
    proofRequest: string | ProofRequest,
    holderDid: string,
  ): Promise<ProofResponse> {
    if (this.cfg.flow === "service-verified") {
      throw new X401WalletError(X401WalletErrorCode.MALFORMED_PROOF_REQUEST, 'the "service-verified" flow does not answer version 1 PROOF-REQUESTs');
    }
    const req = typeof proofRequest === "string" ? this.parseChallenge(proofRequest) : proofRequest;
    const def = await this.fetchDefinition(req.requestId);
    // Anti-substitution: the fetched definition must carry the same verifier nonce the
    // challenge did, or we'd holder-bind the proof to the wrong nonce.
    if (def.nonce !== req.nonce) {
      throw new X401WalletError(
        X401WalletErrorCode.DEFINITION_FETCH_FAILED,
        "presentation definition nonce does not match the challenge nonce",
      );
    }
    const vp = await this.buildVp(def, holderDid);
    return this.submit(def, vp);
  }

  /** Parse a `PROOF-REQUEST` header into a {@link ProofRequest}. */
  parseChallenge(header: string): ProofRequest {
    return parseProofRequest(header);
  }

  /** Fetch the DCQL / presentation definition for a request id. */
  fetchDefinition(requestId: string): Promise<PresentationDefinition> {
    return this.oid4vp().getPresentation(requestId);
  }

  /** Build the VP (delegated derivation + holder-binding signing). */
  buildVp(def: PresentationDefinition, holderDid: string): Promise<Vp> {
    const vc = this.deps.vc;
    if (!vc) return Promise.reject(new X401WalletError(X401WalletErrorCode.VP_BUILD_FAILED, "no VC proof provider is configured"));
    return buildVp(def, holderDid, { vc, signer: this.deps.signer });
  }

  /** Submit the VP and package the returned signed result as a `PROOF-RESPONSE`. */
  submit(def: PresentationDefinition, vp: Vp): Promise<ProofResponse> {
    return this.oid4vp().submitPresentation(
      def,
      vp,
      { ed25519PublicKey: vp.ed25519PublicKey, bbsPublicKey: vp.bbsPublicKey },
      this.deps.submitAuth,
    );
  }
}

// ── Re-exports ────────────────────────────────────────────────────────────────
export {
  defineConfig,
  ZETRIX_OID4VP_URLS,
  DEFAULT_PROOF_REQUEST_HEADER,
  DEFAULT_PROOF_RESPONSE_HEADER,
  DEFAULT_OID4VP_TIMEOUT_MS,
  DEFAULT_ACTION_ID_HEADER,
  DEFAULT_PROOF_POST_TIMEOUT_MS,
} from "./config.js";
export type { X401WalletConfig, X401Flow, ZetrixNetwork } from "./config.js";

export type {
  VerificationData,
  CredentialRequirements,
  ProofRequest,
  PresentationDefinition,
  Vp,
  VerifiedResult,
  ProofResponse,
} from "./model.js";

export type { HolderSigner, PresentationProvider, SubmitAuthProvider, VcProofProvider } from "./signer.js";

export { X401WalletError, X401WalletErrorCode } from "./errors.js";
export type { X401NextStep, X401WalletErrorInfo } from "./errors.js";

export { Oid4vpWalletClient } from "./oid4vp-client.js";

export { buildVp } from "./vp-builder.js";

export { parseProofRequest, packageProofResponse } from "./proof-response.js";

// ── x401 v2 (service-verified flow) ───────────────────────────────────────────
export { jcs, challengeHash } from "./v2/jcs.js";
export { holderDidOf, holderPublicKeyOf } from "./v2/holder.js";
export { parseProofRequestV2, proofRequestVersion } from "./v2/proof-request.js";
export type { ProofRequestV2 } from "./v2/proof-request.js";
export { checkBeforeAnswer } from "./v2/checks.js";
export { checkAgainstCard, verifiedEndpointsOf } from "./v2/service-card.js";
export type { AnswerChecks, CallAmount, ServiceCall } from "./v2/checks.js";
export { buildProof, proofSigningInput } from "./v2/proof.js";
export type { BuiltProof } from "./v2/proof.js";
export { encodeProofResponseV2, newActionId } from "./v2/proof-response.js";
export { postProof } from "./v2/proof-post.js";
export type { ProofPostBody, ProofTokenReply } from "./v2/proof-post.js";
