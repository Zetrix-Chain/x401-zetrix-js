/** PROOF-RESPONSE version 2 (contract §12.1) and the action id (§12.2). */
import { randomUUID } from "node:crypto";

/** base64url (no padding) of {"x401Version":2,"challengeId":...,"proofToken":...}. */
export function encodeProofResponseV2(challengeId: string, proofToken: string): string {
  return Buffer.from(JSON.stringify({ x401Version: 2, challengeId, proofToken }), "utf8").toString("base64url");
}

/** A new action id: a random UUID in lower case (RFC 9562). One per tool call; reuse it for the repeated call and a retry. */
export function newActionId(): string {
  return randomUUID();
}
