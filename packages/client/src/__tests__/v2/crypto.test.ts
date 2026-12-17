/** JCS, challenge hash, holder key and the proof of key possession, checked against the frozen v2 vectors (contract §9). */
import { describe, expect, it } from "vitest";
import { X401WalletError, X401WalletErrorCode } from "../../errors.js";
import { holderDidOf, holderPublicKeyOf, rawKeyOf } from "../../v2/holder.js";
import { challengeHash, jcs } from "../../v2/jcs.js";
import { buildProof, proofSigningInput } from "../../v2/proof.js";
import { HOLDER_DID, HOLDER_PUBLIC_KEY, V, hashVector, proofVector, walletSigner } from "./helpers.js";

describe("jcs and challengeHash (RFC 8785 + SHA-256, §9.1)", () => {
  it.each(V.challengeHash.map((h) => [h.name, h] as const))("reproduces vector %s", (_n, h) => {
    expect(jcs(h.challenge)).toBe(h.canonical);
    expect(challengeHash(h.challenge)).toBe(h.sha256);
  });

  it("does not depend on key order", () => {
    expect(jcs({ b: 1, a: [true, null, { d: "x", c: "y" }] })).toBe('{"a":[true,null,{"c":"y","d":"x"}],"b":1}');
  });

  it("sorts keys by UTF-16 code units", () => {
    expect(jcs({ "€": 1, "😀": 2, a: 3 })).toBe('{"a":3,"€":1,"😀":2}');
  });

  it("writes -0 as 0 and keeps whole numbers", () => {
    expect(jcs({ a: -0, b: 9007199254740991, c: -5 })).toBe('{"a":0,"b":9007199254740991,"c":-5}');
  });

  it.each([
    ["a fraction", { a: 1.5 }],
    ["an unsafe integer", { a: 9007199254740992 }],
    ["Infinity", { a: Infinity }],
    ["NaN", { a: NaN }],
    ["undefined", { a: undefined }],
    ["a function", { a: () => 1 }],
    ["a bigint", { a: 1n }],
    ["a lone surrogate in a value", { a: "x\ud800y" }],
    ["a lone surrogate in a key", { "\udc00": 1 }],
    ["a Date", { a: new Date(0) }],
  ])("refuses %s", (_n, value) => {
    expect(() => jcs(value)).toThrow(TypeError);
  });
});

describe("holder key and DID (§9.3)", () => {
  it("reads the vector holderPublicKey", () => {
    expect(rawKeyOf(HOLDER_PUBLIC_KEY).toString("hex")).toBe(V.holder.rawPublicKeyHex);
    expect(holderDidOf(HOLDER_PUBLIC_KEY)).toBe(HOLDER_DID);
    expect(holderPublicKeyOf(Buffer.from(V.holder.rawPublicKeyHex, "hex"))).toBe(HOLDER_PUBLIC_KEY);
  });

  it("accepts upper-case hex", () => {
    expect(holderDidOf(HOLDER_PUBLIC_KEY.toUpperCase().replace("B001", "b001"))).toBe(HOLDER_DID);
  });

  it.each([
    ["a wrong checksum", HOLDER_PUBLIC_KEY.slice(0, -1) + (HOLDER_PUBLIC_KEY.endsWith("0") ? "1" : "0")],
    ["a wrong prefix", "b002" + HOLDER_PUBLIC_KEY.slice(4)],
    ["a short key", HOLDER_PUBLIC_KEY.slice(0, 70)],
    ["not hex", "b001" + "zz".repeat(36)],
  ])("refuses %s", (_n, key) => {
    expect(() => holderDidOf(key)).toThrow();
  });
});

describe("proof of key possession (§9.2)", () => {
  it.each(V.proof.map((p) => [p.name, p] as const))("builds vector %s", async (_n, p) => {
    const ch = hashVector(p.challengeVector).challenge;
    expect(proofSigningInput(challengeHash(ch), HOLDER_DID)).toBe(p.signingInput);
    const signer = walletSigner();
    const out = await buildProof({ challenge: ch, holderDid: HOLDER_DID, signer });
    expect(out.proof).toBe(p.proof);
    expect(out.holderPublicKey).toBe(HOLDER_PUBLIC_KEY);
    expect(signer.sign).toHaveBeenCalledWith(p.signingInput);
  });

  it("accepts a signer that returns the signature as base64url of the raw bytes", async () => {
    const p = proofVector("proof-tier0-minimal");
    const signer = { sign: async () => ({ signBlob: Buffer.from(p.signatureHex, "hex").toString("base64url"), publicKey: HOLDER_PUBLIC_KEY }) };
    const out = await buildProof({ challenge: hashVector(p.challengeVector).challenge, holderDid: HOLDER_DID, signer });
    expect(out.proof).toBe(p.proof);
  });

  it.each([
    ["the signer fails", walletSigner({ fail: true })],
    ["the signature does not verify", walletSigner({ flip: true })],
    ["the signer's key is not the holder's", walletSigner({ publicKey: `b001${"00".repeat(32)}00000000` })],
    ["the signature is not hex or base64url of 64 bytes", { sign: async () => ({ signBlob: "abc", publicKey: HOLDER_PUBLIC_KEY }) }],
  ])("SIGN_FAILED when %s", async (_n, signer) => {
    const err = await buildProof({ challenge: hashVector("tier0-minimal").challenge, holderDid: HOLDER_DID, signer }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(X401WalletError);
    expect((err as X401WalletError).code).toBe(X401WalletErrorCode.SIGN_FAILED);
  });

  it("SIGN_FAILED when the holder DID is not a did:zid of 64 lower-case hex", async () => {
    const err = await buildProof({ challenge: hashVector("tier0-minimal").challenge, holderDid: HOLDER_DID.toUpperCase(), signer: walletSigner() }).catch((e: unknown) => e);
    expect((err as X401WalletError).code).toBe(X401WalletErrorCode.SIGN_FAILED);
  });
});
