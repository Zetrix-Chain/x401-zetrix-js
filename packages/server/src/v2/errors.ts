/**
 * x401 v2 error codes on the server side (docs/08-wire-contract.md §10.3, §12, §13). Kept apart from the v1
 * `X401ErrorCode`, which stays as locked in §6. AVG's DENY reasons are passed to the agent unchanged, so a
 * reply `code` is a string: one of these, or an AVG reason.
 */

export enum X401V2ErrorCode {
  TOOL_NOT_LISTED = "TOOL_NOT_LISTED",
  ACTION_ID_MISSING = "ACTION_ID_MISSING",
  ACTION_ID_REUSED = "ACTION_ID_REUSED",
  REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE",
  AVG_UNAVAILABLE = "AVG_UNAVAILABLE",
  CHALLENGE_CREATE_FAILED = "CHALLENGE_CREATE_FAILED",
  MALFORMED_PROOF_RESPONSE = "MALFORMED_PROOF_RESPONSE",
  PROOF_TOKEN_INVALID = "PROOF_TOKEN_INVALID",
  INVALID_REQUEST = "INVALID_REQUEST",
  PROOF_REQUEST_NOT_FOUND = "PROOF_REQUEST_NOT_FOUND",
  PROOF_REQUEST_EXPIRED = "PROOF_REQUEST_EXPIRED",
  PROOF_REQUEST_ALREADY_USED = "PROOF_REQUEST_ALREADY_USED",
  CHALLENGE_MISMATCH = "CHALLENGE_MISMATCH",
  PROOF_INVALID = "PROOF_INVALID",
  VERIFIER_UNAVAILABLE = "VERIFIER_UNAVAILABLE",
  VERDICT_INVALID = "VERDICT_INVALID",
  POLICY_BLOCKED = "POLICY_BLOCKED",
  POLICY_LIMIT_EXCEEDED = "POLICY_LIMIT_EXCEEDED",
}

const STATUS: Record<X401V2ErrorCode, number> = {
  TOOL_NOT_LISTED: 403,
  ACTION_ID_MISSING: 400,
  ACTION_ID_REUSED: 409,
  REGISTRY_UNAVAILABLE: 503,
  AVG_UNAVAILABLE: 503,
  CHALLENGE_CREATE_FAILED: 502,
  MALFORMED_PROOF_RESPONSE: 400,
  PROOF_TOKEN_INVALID: 401,
  INVALID_REQUEST: 400,
  PROOF_REQUEST_NOT_FOUND: 404,
  PROOF_REQUEST_EXPIRED: 410,
  PROOF_REQUEST_ALREADY_USED: 422,
  CHALLENGE_MISMATCH: 400,
  PROOF_INVALID: 400,
  VERIFIER_UNAVAILABLE: 503,
  VERDICT_INVALID: 502,
  POLICY_BLOCKED: 403,
  POLICY_LIMIT_EXCEEDED: 403,
};

/** The HTTP status of a code. Any other code is an AVG DENY reason: 403. */
export function statusOf(code: string): number {
  return Object.prototype.hasOwnProperty.call(STATUS, code) ? STATUS[code as X401V2ErrorCode] : 403;
}

/** Why `POLICY_BLOCKED` was answered (the `detail` field). */
export type PolicyBlockedDetail = "TOOL_NOT_ENABLED" | "SETTING_MISSING" | "SETTING_WRONG_TYPE" | "TERMS_UNREADABLE";

export interface X401V2ErrorExtra {
  challengeId?: string;
  missingClaims?: string[];
  retryAfterSec?: number;
  detail?: string;
}

export interface X401V2ErrorOptions {
  /** Overrides the status of the code (an AVG DENY is always 403, whatever its reason). */
  status?: number;
  /** What went wrong, for the service's own log (`onProblem`). Never sent to the agent. */
  internal?: string;
}

export class X401V2Error extends Error {
  readonly code: string;
  readonly status: number;
  readonly extra: X401V2ErrorExtra;
  readonly internal?: string;

  constructor(code: string, message?: string, extra: X401V2ErrorExtra = {}, opts: X401V2ErrorOptions = {}) {
    super(message ?? code);
    this.name = "X401V2Error";
    this.code = code;
    this.status = opts.status ?? statusOf(code);
    this.extra = extra;
    if (opts.internal !== undefined) this.internal = opts.internal;
    Object.setPrototypeOf(this, X401V2Error.prototype);
  }
}

/** The body of every v2 refusal (§10.3). */
export interface V2ErrorBody {
  x401Version: 2;
  code: string;
  message: string;
  challengeId?: string;
  missingClaims?: string[];
  retryAfterSec?: number;
  detail?: string;
}

/** An HTTP answer for the service to send as it is. */
export interface HttpReply {
  status: number;
  headers: Record<string, string>;
  body: unknown;
}

export function errorReply(e: X401V2Error): HttpReply {
  const { challengeId, missingClaims, retryAfterSec, detail } = e.extra;
  const body: V2ErrorBody = {
    x401Version: 2,
    code: e.code,
    message: e.message,
    ...(challengeId !== undefined ? { challengeId } : {}),
    ...(missingClaims !== undefined ? { missingClaims } : {}),
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
    ...(detail !== undefined ? { detail } : {}),
  };
  const headers: Record<string, string> = retryAfterSec !== undefined ? { "Retry-After": String(retryAfterSec) } : {};
  return { status: e.status, headers, body };
}
