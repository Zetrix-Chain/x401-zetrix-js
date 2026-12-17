/**
 * x401 wallet error taxonomy (Part B — client). Distinct from the server-side
 * `X401ErrorCode`; see docs/08-wire-contract.md §6 and the design spec §4.6.
 */

export enum X401WalletErrorCode {
  OID4VP_UNAVAILABLE = "OID4VP_UNAVAILABLE",
  MALFORMED_PROOF_REQUEST = "MALFORMED_PROOF_REQUEST",
  DEFINITION_FETCH_FAILED = "DEFINITION_FETCH_FAILED",
  VP_BUILD_FAILED = "VP_BUILD_FAILED",
  SIGN_FAILED = "SIGN_FAILED",
  SUBMIT_FAILED = "SUBMIT_FAILED",
  // ── x401 v2, service-verified flow (contract §13, Part B) ──
  /** The service card does not allow the call: not Listed, another service's card, or the tool is not under a tier. Nothing was sent. */
  SERVICE_NOT_LISTED = "SERVICE_NOT_LISTED",
  /** The challenge asks for more than the service card allows for the tool's tier (`info.missingClaims`: the claims over it). Nothing was sent. */
  CLAIMS_OVER_CEILING = "CLAIMS_OVER_CEILING",
  /** The proof endpoint is not https on the domain of the service's verified endpoints. Nothing was sent. */
  PROOF_ENDPOINT_NOT_VERIFIED = "PROOF_ENDPOINT_NOT_VERIFIED",
  /** The challenge expired, or the service no longer knows it. Call the tool again, with the same action id. */
  CHALLENGE_EXPIRED = "CHALLENGE_EXPIRED",
  /** The proof could not be delivered or the service could not decide (network, 5xx, bad answer). See `info.next`. */
  PROOF_POST_FAILED = "PROOF_POST_FAILED",
  /** The service refused the proof: AVG's DENY reason, POLICY_BLOCKED, POLICY_LIMIT_EXCEEDED, or a bad proof. Stop and tell the owner. */
  PROOF_DENIED = "PROOF_DENIED",
  /** The service refused the proof token on the tool call. Call the tool again without it, with the same action id. */
  PROOF_TOKEN_INVALID = "PROOF_TOKEN_INVALID",
}

/** What the agent should do after a v2 failure (contract §10.3, §12.3). */
export type X401NextStep = "stop" | "new-challenge" | "retry-later";

/** Details of a v2 failure. Never holds the proof token. */
export interface X401WalletErrorInfo {
  /** HTTP status of the service's answer, when there was one. */
  status?: number;
  /** The service's `code` (for PROOF_DENIED: AVG's reason, POLICY_BLOCKED, ...). */
  serviceCode?: string;
  challengeId?: string;
  missingClaims?: string[];
  /** POLICY_BLOCKED detail: TOOL_NOT_ENABLED, SETTING_MISSING, SETTING_WRONG_TYPE, TERMS_UNREADABLE. */
  detail?: string;
  retryAfterSec?: number;
  next?: X401NextStep;
}

export class X401WalletError extends Error {
  readonly code: X401WalletErrorCode;
  readonly cause?: unknown;
  /** v2 details: the service's code, what to do next, ... */
  readonly info?: X401WalletErrorInfo;

  constructor(code: X401WalletErrorCode, message?: string, cause?: unknown, info?: X401WalletErrorInfo) {
    super(message ?? code);
    this.name = "X401WalletError";
    this.code = code;
    this.cause = cause;
    if (info !== undefined) this.info = info;
    // Restore prototype chain for instanceof across transpile targets.
    Object.setPrototypeOf(this, X401WalletError.prototype);
  }

  /** `message` is non-enumerable on `Error` by default — restore it for `JSON.stringify`. */
  toJSON(): { name: string; code: X401WalletErrorCode; message: string; info?: X401WalletErrorInfo } {
    return { name: this.name, code: this.code, message: this.message, ...(this.info ? { info: this.info } : {}) };
  }
}
