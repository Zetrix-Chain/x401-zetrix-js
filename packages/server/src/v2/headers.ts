/**
 * x401 v2 headers (docs/08-wire-contract.md §8.1, §12.1): base64url (no padding) of UTF-8 JSON.
 */

import { X401V2Error, X401V2ErrorCode } from "./errors.js";

export interface ProofRequestV2 {
  x401Version: 2;
  challenge: Record<string, unknown>;
  proofEndpoint: string;
}

/** Build the `PROOF-REQUEST` header value and the identical body. The challenge is passed through unchanged. */
export function encodeProofRequestV2(
  challenge: Record<string, unknown>,
  proofEndpoint: string,
): { header: string; body: ProofRequestV2 } {
  const body: ProofRequestV2 = { x401Version: 2, challenge, proofEndpoint };
  return { header: Buffer.from(JSON.stringify(body), "utf8").toString("base64url"), body };
}

/** A proof token: printable ASCII, 1 to 512 characters (§11). */
export const PROOF_TOKEN_FORMAT = /^[\x21-\x7e]{1,512}$/;

function malformed(why: string): never {
  throw new X401V2Error(X401V2ErrorCode.MALFORMED_PROOF_RESPONSE, `PROOF-RESPONSE ${why}`);
}

/** Read a v2 `PROOF-RESPONSE` header. Throws MALFORMED_PROOF_RESPONSE for anything else, a v1 response included. */
export function decodeProofResponseV2(value: string): { challengeId: string; proofToken: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    malformed("is not base64url JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) malformed("is not an object");
  const o = parsed as Record<string, unknown>;
  if (o.x401Version !== 2) malformed("is not x401 version 2");
  if (typeof o.challengeId !== "string" || o.challengeId === "") malformed("has no challengeId");
  if (typeof o.proofToken !== "string" || !PROOF_TOKEN_FORMAT.test(o.proofToken)) malformed("has no valid proofToken");
  return { challengeId: o.challengeId, proofToken: o.proofToken };
}

/** Read one request header case-insensitively; an array gives its first value; empty counts as absent. */
export function readHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const want = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== want) continue;
    const first = Array.isArray(value) ? value[0] : value;
    if (first !== undefined && first !== "") return first;
  }
  return undefined;
}
