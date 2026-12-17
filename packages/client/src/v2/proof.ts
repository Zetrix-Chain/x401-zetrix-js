/**
 * The proof of key possession (contract §9.2): a compact JWS, EdDSA, over {challenge hash, holder DID}. The signature is
 * made by the wallet's signer (Wallet BE and HSM); the SDK never holds a key. It checks the signature itself before
 * anything is sent, so a wrong key or a bad signature never reaches the service.
 */
import { createPublicKey, verify } from "node:crypto";
import { X401WalletError, X401WalletErrorCode } from "../errors.js";
import { isRecord } from "../guards.js";
import type { HolderSigner } from "../signer.js";
import { holderDidOf, rawKeyOf } from "./holder.js";
import { challengeHash } from "./jcs.js";

const HEADER = '{"alg":"EdDSA","typ":"JWT"}';
const HOLDER_DID = /^did:zid:[0-9a-f]{64}$/;
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const b64u = (v: string | Buffer): string => Buffer.from(v).toString("base64url");

/** ASCII of base64url(header) + "." + base64url(payload). Key order of the payload is fixed: challenge, holder. */
export function proofSigningInput(hash: string, holderDid: string): string {
  return `${b64u(HEADER)}.${b64u(JSON.stringify({ challenge: hash, holder: holderDid }))}`;
}

const signFailed = (message: string, cause?: unknown): X401WalletError => new X401WalletError(X401WalletErrorCode.SIGN_FAILED, message, cause);

/** The 64 signature bytes from what a signer returns: 128 hex characters (the wallet's form) or base64url of the bytes. */
function signatureBytes(blob: string): Buffer {
  if (/^[0-9a-fA-F]{128}$/.test(blob)) return Buffer.from(blob, "hex");
  if (/^[A-Za-z0-9_-]{86}$/.test(blob)) {
    const b = Buffer.from(blob, "base64url");
    if (b.length === 64) return b;
  }
  throw signFailed("the signer's signature is not 64 bytes as hex or base64url");
}

export interface BuiltProof {
  /** The compact JWS, signature as base64url of the 64 raw bytes. */
  proof: string;
  holderPublicKey: string;
}

export async function buildProof(input: { challenge: unknown; holderDid: string; signer: HolderSigner }): Promise<BuiltProof> {
  if (!HOLDER_DID.test(input.holderDid)) throw signFailed("the holder DID must be did:zid: and 64 lower-case hex characters");
  const signingInput = proofSigningInput(challengeHash(input.challenge), input.holderDid);
  let out: unknown;
  try {
    out = await input.signer.sign(signingInput);
  } catch (cause) {
    throw signFailed("the wallet could not sign the proof", cause);
  }
  if (!isRecord(out) || typeof out.signBlob !== "string" || typeof out.publicKey !== "string") throw signFailed("the signer returned no signature");
  let raw: Buffer;
  try {
    raw = rawKeyOf(out.publicKey);
  } catch (cause) {
    throw signFailed("the signer's public key is not a holder key", cause);
  }
  if (holderDidOf(out.publicKey) !== input.holderDid) throw signFailed("the signer's key is not the key of the holder DID");
  const sig = signatureBytes(out.signBlob);
  const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: "der", type: "spki" });
  if (!verify(null, Buffer.from(signingInput, "ascii"), key, sig)) throw signFailed("the signature does not verify with the holder key");
  return { proof: `${signingInput}.${b64u(sig)}`, holderPublicKey: out.publicKey };
}
