import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import canonicalize from 'canonicalize'
import { describe, expect, it } from 'vitest'

/**
 * The x401 v2 frozen test vectors (docs/vectors/x401-v2-vectors.json, contract docs/08-wire-contract.md §7-§15).
 * Every value is recomputed here from first principles (node:crypto + an RFC 8785 library), so a change to the file
 * that does not reproduce fails. The client and server packages test their own code against the same file.
 */

interface HashVector { name: string; challenge: Record<string, unknown>; canonical: string; sha256: string }
interface ProofVector { name: string; challengeVector: string; header: string; payload: string; signingInput: string; signatureHex: string; proof: string; proofWalletForm: string }
interface Vectors {
  holder: { seedText: string; seedHex: string; rawPublicKeyHex: string; holderPublicKey: string; holderDid: string; zetrixPrivateKey: string }
  challengeHash: HashVector[]
  proof: ProofVector[]
  proofRequest: { json: string; headerValue: string; challengeVector: string }
  proofResponse: { json: string; headerValue: string }
  proofPost: { body: Record<string, unknown> }
}

const file = fileURLToPath(new URL('../../../docs/vectors/x401-v2-vectors.json', import.meta.url))
const v: Vectors = JSON.parse(readFileSync(file, 'utf8'))

const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest()
const sha256Hex = (text: string) => sha256(Buffer.from(text, 'utf8')).toString('hex')
const jcs = (value: unknown): string => {
  const text = canonicalize(value)
  if (text === undefined) throw new TypeError('not JSON')
  return text
}
const hashChallenge = (challenge: unknown) => sha256Hex(jcs(challenge))
const fromB64u = (s: string) => Buffer.from(s, 'base64url')
const hashOf = (name: string) => {
  const h = v.challengeHash.find((x) => x.name === name)
  if (h === undefined) throw new Error(`no hash vector ${name}`)
  return h
}

const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex')
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex')
const privateKeyOf = (seed: Buffer) => createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: 'der', type: 'pkcs8' })
const publicKeyOf = (raw: Buffer) => createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' })

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
function base58Decode(s: string): Buffer {
  let n = 0n
  for (const ch of s) {
    const i = B58.indexOf(ch)
    if (i < 0) throw new Error('not base58')
    n = n * 58n + BigInt(i)
  }
  const hex = n.toString(16)
  return Buffer.from(hex.length % 2 === 0 ? hex : '0' + hex, 'hex')
}

describe('x401 v2 vectors: challenge hash (RFC 8785 JCS, then SHA-256 hex)', () => {
  it('holds the four AVG vectors', () => {
    expect(v.challengeHash.map((x) => x.name)).toEqual(['tier0-minimal', 'tier4-amount-destination', 'non-ascii-text', 'escaped-characters'])
  })

  it.each(v.challengeHash.map((x) => [x.name, x] as const))('%s: canonical text and hash reproduce', (_name, x) => {
    expect(jcs(x.challenge)).toBe(x.canonical)
    expect(hashChallenge(x.challenge)).toBe(x.sha256)
    expect(x.sha256).toMatch(/^[0-9a-f]{64}$/)
  })

  it('writes non-ASCII text as raw UTF-8, not \\u escapes', () => {
    const x = hashOf('non-ascii-text')
    expect(x.canonical).toContain('金店')
    expect(x.canonical).not.toMatch(/\\u[0-9a-fA-F]{4}/)
  })

  it('does not depend on key order: a reordered challenge gives the same hash', () => {
    const x = hashOf('tier4-amount-destination')
    const reordered = Object.fromEntries(Object.entries(x.challenge).reverse())
    expect(JSON.stringify(reordered)).not.toBe(JSON.stringify(x.challenge))
    expect(hashChallenge(reordered)).toBe(x.sha256)
  })

  it('changes when any one field changes, and when a null field is left out', () => {
    const x = hashOf('tier0-minimal')
    expect(hashChallenge({ ...x.challenge, nonce: 'other' })).not.toBe(x.sha256)
    const { destination: _dropped, ...withoutDestination } = x.challenge
    expect(hashChallenge(withoutDestination)).not.toBe(x.sha256)
  })
})

describe('x401 v2 vectors: test holder key', () => {
  const seed = Buffer.from(v.holder.seedHex, 'hex')

  it('seed is SHA-256 of the seed text', () => {
    expect(v.holder.seedHex).toBe(sha256Hex(v.holder.seedText))
  })

  it('public key, holderPublicKey and holderDid follow from the seed', () => {
    const raw = createPublicKey(privateKeyOf(seed)).export({ format: 'der', type: 'spki' }).subarray(SPKI_ED25519.length)
    expect(raw.toString('hex')).toBe(v.holder.rawPublicKeyHex)
    const body = Buffer.concat([Buffer.from([0xb0, 0x01]), raw])
    const checksum = sha256(sha256(body)).subarray(0, 4)
    expect(v.holder.holderPublicKey).toBe(body.toString('hex') + checksum.toString('hex'))
    expect(v.holder.holderPublicKey).toHaveLength(76)
    expect(v.holder.holderDid).toBe('did:zid:' + v.holder.rawPublicKeyHex)
  })

  it('zetrixPrivateKey decodes to the same seed with a valid checksum', () => {
    const bytes = base58Decode(v.holder.zetrixPrivateKey)
    expect(bytes).toHaveLength(41)
    expect(bytes.subarray(0, 4).toString('hex')).toBe('da379f01')
    expect(bytes.subarray(4, 36).toString('hex')).toBe(v.holder.seedHex)
    expect(bytes[36]).toBe(0)
    expect(bytes.subarray(37)).toEqual(sha256(sha256(bytes.subarray(0, 37))).subarray(0, 4))
  })
})

describe('x401 v2 vectors: proof of key possession (compact EdDSA JWS)', () => {
  const seed = Buffer.from(v.holder.seedHex, 'hex')
  const pub = publicKeyOf(Buffer.from(v.holder.rawPublicKeyHex, 'hex'))

  it.each(v.proof.map((p) => [p.name, p] as const))('%s: header, payload and signing input', (_name, p) => {
    expect(p.header).toBe('{"alg":"EdDSA","typ":"JWT"}')
    expect(p.payload).toBe(JSON.stringify({ challenge: hashOf(p.challengeVector).sha256, holder: v.holder.holderDid }))
    expect(p.signingInput).toBe(`${Buffer.from(p.header).toString('base64url')}.${Buffer.from(p.payload).toString('base64url')}`)
  })

  it.each(v.proof.map((p) => [p.name, p] as const))('%s: signature is deterministic and verifies with the holder key', (_name, p) => {
    const sig = sign(null, Buffer.from(p.signingInput, 'utf8'), privateKeyOf(seed))
    expect(sig.toString('hex')).toBe(p.signatureHex)
    expect(verify(null, Buffer.from(p.signingInput, 'utf8'), pub, sig)).toBe(true)
  })

  it.each(v.proof.map((p) => [p.name, p] as const))('%s: proof is header.payload.base64url(64 raw bytes)', (_name, p) => {
    const [head, body, part] = p.proof.split('.') as [string, string, string]
    expect(`${head}.${body}`).toBe(p.signingInput)
    expect(part).toHaveLength(86)
    expect(fromB64u(part).toString('hex')).toBe(p.signatureHex)
    const payload = JSON.parse(fromB64u(body).toString('utf8'))
    expect(payload).toEqual({ challenge: hashOf(p.challengeVector).sha256, holder: v.holder.holderDid })
  })

  it.each(v.proof.map((p) => [p.name, p] as const))('%s: wallet form carries base64url of the signature hex text', (_name, p) => {
    const [head, body, part] = p.proofWalletForm.split('.') as [string, string, string]
    expect(`${head}.${body}`).toBe(p.signingInput)
    expect(part).toHaveLength(171)
    expect(fromB64u(part).toString('latin1')).toBe(p.signatureHex)
  })

  it('a proof made for one challenge does not carry the hash of another', () => {
    const [p0] = v.proof
    const payload = JSON.parse(fromB64u(p0!.proof.split('.')[1]!).toString('utf8'))
    expect(payload.challenge).not.toBe(hashOf('tier4-amount-destination').sha256)
  })
})

describe('x401 v2 vectors: headers and the proof POST body', () => {
  it('PROOF-REQUEST header decodes to the JSON, and its challenge hashes to the challenge vector', () => {
    const decoded = fromB64u(v.proofRequest.headerValue).toString('utf8')
    expect(decoded).toBe(v.proofRequest.json)
    expect(v.proofRequest.headerValue).not.toContain('=')
    const pr = JSON.parse(decoded)
    expect(Object.keys(pr).sort()).toEqual(['challenge', 'proofEndpoint', 'x401Version'])
    expect(pr.x401Version).toBe(2)
    expect(new URL(pr.proofEndpoint).protocol).toBe('https:')
    expect(hashChallenge(pr.challenge)).toBe(hashOf(v.proofRequest.challengeVector).sha256)
  })

  it('PROOF-RESPONSE header decodes to {x401Version: 2, challengeId, proofToken}', () => {
    const decoded = fromB64u(v.proofResponse.headerValue).toString('utf8')
    expect(decoded).toBe(v.proofResponse.json)
    const pr = JSON.parse(decoded)
    expect(Object.keys(pr).sort()).toEqual(['challengeId', 'proofToken', 'x401Version'])
    expect(pr.x401Version).toBe(2)
    expect(pr.challengeId).toBe(hashOf('tier4-amount-destination').challenge.challengeId)
  })

  it('proof POST body has exactly the fields AVG /v1/verify takes, with the tier0 proof and the test holder key', () => {
    const b = v.proofPost.body
    expect(Object.keys(b).sort()).toEqual(['challengeId', 'holderPublicKey', 'presentation', 'proof'])
    expect(b.challengeId).toBe(hashOf('tier0-minimal').challenge.challengeId)
    expect(b.proof).toBe(v.proof[0]!.proof)
    expect(b.holderPublicKey).toBe(v.holder.holderPublicKey)
  })
})
