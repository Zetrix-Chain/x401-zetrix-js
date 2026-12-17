/** The holder key and DID forms of contract §9.3. */
import { createHash } from "node:crypto";

const PREFIX = Buffer.from([0xb0, 0x01]);
const sha256 = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
const checksumOf = (raw: Buffer): Buffer => sha256(sha256(Buffer.concat([PREFIX, raw]))).subarray(0, 4);

/** "b001" + 64 hex of the raw Ed25519 key + 8 hex checksum. */
export function holderPublicKeyOf(raw: Buffer): string {
  if (raw.length !== 32) throw new Error("holder key: an Ed25519 key is 32 bytes");
  return `b001${raw.toString("hex")}${checksumOf(raw).toString("hex")}`;
}

/** The raw 32-byte key of a holderPublicKey. Throws when the form or the checksum is wrong. */
export function rawKeyOf(holderPublicKey: string): Buffer {
  if (!/^b001[0-9a-fA-F]{72}$/.test(holderPublicKey)) throw new Error('holder key: expected "b001" + 72 hex characters');
  const raw = Buffer.from(holderPublicKey.slice(4, 68), "hex");
  const sum = Buffer.from(holderPublicKey.slice(68), "hex");
  if (!checksumOf(raw).equals(sum)) throw new Error("holder key: the checksum does not match");
  return raw;
}

/** did:zid: + the 64 lower-case hex characters of the raw key. */
export function holderDidOf(holderPublicKey: string): string {
  return `did:zid:${rawKeyOf(holderPublicKey).toString("hex")}`;
}
