/**
 * POST the answer to the service's proof endpoint (contract §10.1) and read its reply (§10.3, §11). No redirects,
 * a timeout, and at most 64 KiB of reply is read. The proof token is never put in an error.
 */
import { X401WalletError, X401WalletErrorCode } from "../errors.js";
import type { X401WalletErrorInfo } from "../errors.js";
import { isRecord } from "../guards.js";

export const MAX_REPLY_BYTES = 64 * 1024;
/** §11: printable ASCII, at most 512 characters (the server SDK's own limit too). */
const TOKEN = /^[\x21-\x7e]{1,512}$/;
/** §11: Tier 0 300 to 1800 s, Tier 1 to 4 120 s. Anything above 1800 s is not a valid answer. */
const MAX_EXPIRES_IN = 1800;
const MAX_RETRY_AFTER = 3600;
/** Service-sent codes and claim names reach the agent (often an LLM): only short tokens pass. */
const SHORT = /^[A-Za-z0-9_.:-]{1,64}$/;
const MAX_CLAIMS = 32;
const short = (v: unknown): string | undefined => (typeof v === "string" && SHORT.test(v) ? v : undefined);
/** The service's free text: control characters removed, at most 300 characters. */
const plain = (v: unknown): string | undefined =>
  typeof v === "string"
    ? Array.from(v.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "")).slice(0, 300).join("")
    : undefined;

export interface ProofPostBody {
  challengeId: string;
  presentation: unknown;
  proof: string;
  holderPublicKey: string;
}

export interface ProofTokenReply {
  proofToken: string;
  /** seconds */
  expiresIn: number;
}

async function readCapped(res: Response): Promise<string | undefined> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_REPLY_BYTES) return undefined;
  if (!res.body) return "";
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_REPLY_BYTES) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
    parts.push(value);
  }
  return Buffer.concat(parts).toString("utf8");
}

function parse(text: string | undefined): Record<string, unknown> | undefined {
  if (text === undefined) return undefined;
  try {
    const v: unknown = JSON.parse(text);
    return isRecord(v) ? v : undefined;
  } catch {
    return undefined;
  }
}

function retryAfter(body: Record<string, unknown> | undefined, res: Response): number | undefined {
  const ok = (n: number): number | undefined => (n <= MAX_RETRY_AFTER ? n : undefined);
  if (typeof body?.retryAfterSec === "number" && Number.isInteger(body.retryAfterSec) && body.retryAfterSec >= 0) return ok(body.retryAfterSec);
  const h = res.headers.get("retry-after");
  return h !== null && /^\d{1,6}$/.test(h) ? ok(Number(h)) : undefined;
}

/** The error for a refusal, by status (§10.3). */
function refusal(res: Response, body: Record<string, unknown> | undefined, challengeId: string): X401WalletError {
  const info: X401WalletErrorInfo = { status: res.status, challengeId };
  const code = short(body?.code);
  if (code !== undefined) info.serviceCode = code;
  const message = plain(body?.message);
  const s = res.status;
  if (s === 400 || s === 403) {
    if (Array.isArray(body?.missingClaims)) {
      info.missingClaims = body.missingClaims.map(short).filter((c): c is string => c !== undefined).slice(0, MAX_CLAIMS);
    }
    const detail = short(body?.detail);
    if (detail !== undefined) info.detail = detail;
    return new X401WalletError(X401WalletErrorCode.PROOF_DENIED, message ?? `The service refused the proof (${info.serviceCode ?? s})`, undefined, { ...info, next: "stop" });
  }
  if (s === 404 || s === 410 || s === 422) {
    return new X401WalletError(X401WalletErrorCode.CHALLENGE_EXPIRED, message ?? "The challenge is no longer open; call the tool again", undefined, { ...info, next: "new-challenge" });
  }
  if (s === 502) {
    return new X401WalletError(X401WalletErrorCode.PROOF_POST_FAILED, message ?? "The service could not check the verdict", undefined, { ...info, next: "new-challenge" });
  }
  const after = retryAfter(body, res);
  if (after !== undefined) info.retryAfterSec = after;
  return new X401WalletError(X401WalletErrorCode.PROOF_POST_FAILED, message ?? `The proof endpoint answered ${s}`, undefined, { ...info, next: s >= 500 ? "retry-later" : "stop" });
}

export async function postProof(
  url: string,
  body: ProofPostBody,
  opts: { fetch: typeof fetch; timeoutMs: number },
): Promise<ProofTokenReply> {
  const challengeId = body.challengeId;
  let res: Response;
  let text: string | undefined;
  try {
    res = await opts.fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
    text = await readCapped(res);
  } catch (cause) {
    throw new X401WalletError(X401WalletErrorCode.PROOF_POST_FAILED, "The proof endpoint could not be reached", cause, { challengeId, next: "retry-later" });
  }
  const json = parse(text);
  if (res.status !== 200) throw refusal(res, json, challengeId);
  const bad = (why: string) => new X401WalletError(X401WalletErrorCode.PROOF_POST_FAILED, `The proof endpoint answered 200 ${why}`, undefined, { status: 200, challengeId, next: "new-challenge" });
  if (json === undefined) throw bad("with no JSON body (or one over 64 KiB)");
  if (json.x401Version !== 2) throw bad("without x401Version 2");
  if (json.challengeId !== challengeId) throw bad("for another challenge");
  if (typeof json.proofToken !== "string" || !TOKEN.test(json.proofToken)) throw bad("without a usable proofToken");
  if (typeof json.expiresIn !== "number" || !Number.isInteger(json.expiresIn) || json.expiresIn <= 0 || json.expiresIn > MAX_EXPIRES_IN) throw bad("without a usable expiresIn (1 to 1800 s)");
  return { proofToken: json.proofToken, expiresIn: json.expiresIn };
}
