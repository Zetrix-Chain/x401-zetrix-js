import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify, type KeyObject } from 'node:crypto'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import canonicalize from 'canonicalize'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { X401ServiceVerifier, type CallAmount, type HttpReply } from 'x401-zetrix-server'
import { X401Wallet, X401WalletError } from 'x401-zetrix-client'

/**
 * x401 v2 end to end over real HTTP: a service (node:http + the built x401-zetrix-server SDK) and an agent that
 * builds the proof of key possession as contract §9 says (RFC 8785 JCS + SHA-256, EdDSA over {challenge, holder}).
 * AVG and the Zetrix Registry are a mock that checks the agent's proof against the stored challenge and signs an
 * ES256 verdict. The mock AVG keeps the action id exactly as it was sent, so these tests also show the SDK does
 * not rely on AVG to lower-case it.
 */

const AVG = 'https://avg.example.test'
const REGISTRY = 'https://registry.example.test'
const SERVICE_DID = `did:zid:${'ab'.repeat(32)}`
const AUDIENCE = 'svc_integration'
const PROOF_ENDPOINT = 'https://api.example-service.test/x401/proof'

const b64u = (v: string | Buffer) => Buffer.from(v).toString('base64url')
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest()
const jcs = (v: unknown) => {
  const t = canonicalize(v)
  if (t === undefined) throw new TypeError('not JSON')
  return t
}
const hashChallenge = (c: unknown) => sha256(Buffer.from(jcs(c), 'utf8')).toString('hex')

// ---- agent key (contract §9.3)
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex')
function makeAgent() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const raw = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12)
  const prefixed = Buffer.concat([Buffer.from([0xb0, 0x01]), raw])
  const checksum = sha256(sha256(prefixed)).subarray(0, 4)
  return { privateKey, did: `did:zid:${raw.toString('hex')}`, holderPublicKey: `b001${raw.toString('hex')}${checksum.toString('hex')}` }
}
type Agent = ReturnType<typeof makeAgent>

function proofOf(agent: Agent, challenge: unknown): string {
  const input = `${b64u(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }))}.${b64u(JSON.stringify({ challenge: hashChallenge(challenge), holder: agent.did }))}`
  return `${input}.${b64u(sign(null, Buffer.from(input), agent.privateKey))}`
}

// ---- mock AVG + Registry
const ownerSettings = {
  type: 'object',
  properties: { dailyMax: { type: 'number', description: 'Most per day', 'x-unit': 'currency', 'x-currency': 'MYR' } },
  required: ['dailyMax'],
  additionalProperties: false,
}
const agentCard = {
  type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
  name: 'Integration service',
  active: true,
  zetrix: {
    entryType: 'service',
    listingState: 'Listed',
    didZid: { did: SERVICE_DID },
    verifiedEndpoints: ['https://api.example-service.test/v1'],
    tierSettings: {
      tier0: { agentCert: 'either', idIssuers: ['mydigitalid'] },
      tier3: { agentCert: 'verified', idIssuers: ['mydigitalid'] },
    },
    policy: {
      serviceVersion: '1.0.0',
      tier0: [{ tool: 'GetPrices', endpoint: '/v1/prices', description: 'Prices' }],
      tier1: [],
      tier2: [],
      tier3: [{ tool: 'PlaceOrder', endpoint: '/v1/orders', description: 'Order', ownerSettings }],
      tier4: [],
      recovery: [],
    },
  },
}

function mockAvg() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = { ...(publicKey.export({ format: 'jwk' }) as object), kid: 'it-1', alg: 'ES256', use: 'sig' }
  const challenges = new Map<string, Record<string, unknown>>()
  const sent: Record<string, unknown>[] = []
  const state = { policyTerms: '[]' }
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  const signVerdict = (key: KeyObject, payload: object) => {
    const input = `${b64u(JSON.stringify({ alg: 'ES256', typ: 'avg-verdict+jwt', kid: 'it-1' }))}.${b64u(JSON.stringify(payload))}`
    return `${input}.${b64u(sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }))}`
  }

  const fetchFn = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input)
    if (url === `${REGISTRY}/v1/entries/by-did/${SERVICE_DID}/agent-card.json`) return json(200, agentCard)
    if (url === `${AVG}/.well-known/jwks.json`) return json(200, { keys: [jwk] })
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
    if (url === `${AVG}/v1/challenge`) {
      sent.push(body)
      const now = new Date()
      const c = {
        challengeId: randomUUID(),
        nonce: b64u(randomUUID()),
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 300_000).toISOString(),
        tier: body.tier,
        actionId: body.actionId ?? null, // kept as sent: the SDK must not need AVG to normalise it
        // as AVG builds them from the tier settings above (the client checks them against the card)
        credentials: body.tier === 0
          ? [{ type: 'agentCert', accepted: [{ level: 'verified', templateId: 't-verified', issuerDid: null }, { level: 'basic', templateId: 't-basic', issuerDid: null }], acceptedIdIssuers: ['mydigitalid'] }]
          : [{ type: 'agentCert', accepted: [{ level: 'verified', templateId: 't-verified', issuerDid: null }], acceptedIdIssuers: ['mydigitalid'] }, { type: 'policyVc' }],
        requestedClaims: ['agentName', 'ownerVerified', 'evidenceProvider', 'evidenceAssuranceLevel', 'evidenceDate'],
        service: { name: 'Integration service', did: SERVICE_DID },
        amount: body.amount ?? null,
        destination: body.destination ?? null,
        ageCheck: null,
      }
      challenges.set(c.challengeId, c)
      return json(201, c)
    }
    if (url === `${AVG}/v1/verify`) {
      const c = challenges.get(String(body.challengeId))
      if (!c) return json(404, { code: 'PROOF_REQUEST_NOT_FOUND' })
      challenges.delete(String(body.challengeId))
      // the agent's proof: EdDSA by the key in holderPublicKey, over the hash of the challenge AVG stored
      const raw = Buffer.from(String(body.holderPublicKey).slice(4, 68), 'hex')
      const [h, p, s] = String(body.proof).split('.')
      const claims = JSON.parse(Buffer.from(p!, 'base64url').toString('utf8')) as { challenge: string; holder: string }
      const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' })
      const ok = verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s!, 'base64url')) && claims.challenge === hashChallenge(c) && claims.holder === `did:zid:${raw.toString('hex')}`
      const iat = Math.floor(Date.now() / 1000)
      const verdict = {
        iss: AVG, aud: AUDIENCE, jti: c.challengeId, iat, exp: iat + 300,
        decision: ok ? 'ALLOW' : 'DENY', reason: ok ? 'VERIFIED' : 'PROOF_INVALID',
        challengeId: c.challengeId, actionId: c.actionId, tier: c.tier, serviceDid: SERVICE_DID,
        agentDid: claims.holder, ownerDid: `did:zid:${'ef'.repeat(32)}`,
        ...(ok && Number(c.tier) > 0 ? { policyTerms: state.policyTerms, serviceVersion: '1.0.0' } : {}),
      }
      return json(200, { decision: verdict.decision, reason: verdict.reason, challengeId: c.challengeId, verdict: signVerdict(privateKey, verdict) })
    }
    throw new Error(`unexpected fetch ${url}`)
  }
  return { fetch: fetchFn as typeof fetch, sent, state }
}

// ---- the service: node:http + the SDK
const avg = mockAvg()
const spentToday = new Map<string, number>()
const verifier = new X401ServiceVerifier(
  { avgUrl: AVG, avgApiKey: 'avg_integration_placeholder', audience: AUDIENCE, serviceDid: SERVICE_DID, registryUrl: REGISTRY, proofEndpoint: PROOF_ENDPOINT },
  {
    fetch: avg.fetch,
    // the service's own limit (POLICY_LIMIT_EXCEEDED needs this hook; the SDK counts nothing itself)
    checkPolicy: ({ agentDid, policy, amount }) => {
      const value = amount && 'value' in amount ? Number(amount.value) : 0
      const total = (spentToday.get(agentDid) ?? 0) + value
      return total > Number(policy.dailyMax) ? { ok: false, message: 'Daily limit reached' } : { ok: true }
    },
  },
)

const TOOLS: Record<string, { tool: string; amount?: (b: Record<string, unknown>) => CallAmount }> = {
  'GET /v1/prices': { tool: 'GetPrices' },
  'POST /v1/orders': { tool: 'PlaceOrder', amount: (b) => ({ value: String(b.total), currency: 'MYR' }) },
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  let text = ''
  for await (const chunk of req) text += chunk
  return text ? (JSON.parse(text) as Record<string, unknown>) : {}
}

let server: Server
let base = ''
beforeAll(async () => {
  server = createServer(async (req, res) => {
    const send = (r: HttpReply) => {
      res.writeHead(r.status, { 'content-type': 'application/json', ...r.headers })
      res.end(JSON.stringify(r.body))
    }
    const body = await readJson(req)
    if (req.method === 'POST' && req.url === '/x401/proof') return send(await verifier.handleProof(body))
    const route = TOOLS[`${req.method} ${req.url}`]
    if (!route) return send({ status: 404, headers: {}, body: {} })
    const r = await verifier.handleCall({ tool: route.tool, headers: req.headers, ...(route.amount ? { amount: route.amount(body) } : {}) })
    if (!r.allowed) return send(r.reply)
    if (route.amount) spentToday.set(r.agent.agentDid, (spentToday.get(r.agent.agentDid) ?? 0) + Number(body.total))
    send({ status: 200, headers: {}, body: { ok: true, agent: r.agent } })
  })
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
afterAll(() => new Promise<void>((done) => server.close(() => done())))

// ---- the agent side
interface Res { status: number; headers: Headers; body: Record<string, unknown> }
async function call(method: string, path: string, headers: Record<string, string>, body?: unknown): Promise<Res> {
  const r = await fetch(`${base}${path}`, { method, headers: { 'content-type': 'application/json', ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) })
  return { status: r.status, headers: r.headers, body: (await r.json()) as Record<string, unknown> }
}

/** Call without a proof, answer the PROOF-REQUEST, and return the PROOF-RESPONSE header value and the proof reply. */
async function prove(agent: Agent, method: string, path: string, actionId: string, body?: unknown, tamper = false) {
  const first = await call(method, path, { 'X401-ACTION-ID': actionId }, body)
  expect(first.status).toBe(401)
  const pr = JSON.parse(Buffer.from(first.headers.get('proof-request')!, 'base64url').toString('utf8')) as { x401Version: number; challenge: Record<string, unknown>; proofEndpoint: string }
  expect(pr.x401Version).toBe(2)
  expect(pr.proofEndpoint).toBe(PROOF_ENDPOINT)
  const signed = tamper ? { ...pr.challenge, nonce: 'changed' } : pr.challenge
  // the proof endpoint is HTTPS in the PROOF-REQUEST; this test serves its path on the local server
  const proof = await call('POST', new URL(pr.proofEndpoint).pathname, {}, {
    challengeId: pr.challenge.challengeId,
    presentation: { holder: agent.did, verifiableCredential: ['<Agent Cert>'] },
    proof: proofOf(agent, signed),
    holderPublicKey: agent.holderPublicKey,
  })
  const header = b64u(JSON.stringify({ x401Version: 2, challengeId: pr.challenge.challengeId, proofToken: proof.body.proofToken }))
  return { first, proof, header }
}

describe('x401 v2 service flow over HTTP (SDK + mock AVG and Registry)', () => {
  it('Tier 0: 401 → proof → token → call; the token is reusable, each action id runs once', async () => {
    const agent = makeAgent()
    const id = randomUUID()
    const { first, proof, header } = await prove(agent, 'GET', '/v1/prices', id)
    expect(first.headers.get('cache-control')).toBe('no-store')
    expect(proof.status).toBe(200)
    expect(proof.body.expiresIn).toBe(900)
    const ok = await call('GET', '/v1/prices', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': header })
    expect(ok.status).toBe(200)
    expect(ok.body.agent).toMatchObject({ agentDid: agent.did, tier: 0, actionId: id })
    expect((await call('GET', '/v1/prices', { 'X401-ACTION-ID': randomUUID(), 'PROOF-RESPONSE': header })).status).toBe(200)
    const again = await call('GET', '/v1/prices', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': header })
    expect(again.status).toBe(409)
    expect(again.body.code).toBe('ACTION_ID_REUSED')
  })

  it('Tier 3 with an upper-case action id: the SDK lower-cases it itself; the token is single use and bound to the amount', async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: true, policy: { dailyMax: 100 } }])
    const agent = makeAgent()
    const id = randomUUID().toUpperCase()
    const { proof, header } = await prove(agent, 'POST', '/v1/orders', id, { total: '10.00' })
    expect(avg.sent.at(-1)).toMatchObject({ tier: 3, actionId: id.toLowerCase(), amount: { value: '10.00', currency: 'MYR' } })
    expect(proof.status).toBe(200)
    expect(proof.body.expiresIn).toBe(120)
    const other = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': header }, { total: '99.00' })
    expect(other.status).toBe(401)
    expect(other.body.code).toBe('PROOF_TOKEN_INVALID')
    const ok = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': header }, { total: '10.00' })
    expect(ok.status).toBe(200)
    expect(ok.body.agent).toMatchObject({ agentDid: agent.did, tier: 3, actionId: id.toLowerCase() })
    const twice = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': header }, { total: '10.00' })
    expect(twice.status).toBe(401)
    expect(twice.body.code).toBe('PROOF_TOKEN_INVALID')
  })

  it('Tier 3: the owner has not enabled the tool → 403 POLICY_BLOCKED with detail, no token', async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: false, policy: { dailyMax: 100 } }])
    const { proof } = await prove(makeAgent(), 'POST', '/v1/orders', randomUUID(), { total: '5.00' })
    expect(proof.status).toBe(403)
    expect(proof.body).toMatchObject({ code: 'POLICY_BLOCKED', detail: 'TOOL_NOT_ENABLED' })
    expect(proof.body.proofToken).toBeUndefined()
  })

  it("Tier 3: over the service's own daily limit (checkPolicy) → 403 POLICY_LIMIT_EXCEEDED", async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: true, policy: { dailyMax: 20 } }])
    const agent = makeAgent()
    const id = randomUUID()
    const a = await prove(agent, 'POST', '/v1/orders', id, { total: '15.00' })
    expect(a.proof.status).toBe(200)
    expect((await call('POST', '/v1/orders', { 'X401-ACTION-ID': id, 'PROOF-RESPONSE': a.header }, { total: '15.00' })).status).toBe(200)
    // 15 already spent today; another 15 goes over the owner's dailyMax of 20
    const b = await prove(agent, 'POST', '/v1/orders', randomUUID(), { total: '15.00' })
    expect(b.proof.status).toBe(403)
    expect(b.proof.body).toMatchObject({ code: 'POLICY_LIMIT_EXCEEDED', message: 'Daily limit reached' })
  })

  it('a proof over another challenge → AVG DENY → 403 PROOF_INVALID, no token', async () => {
    const { proof } = await prove(makeAgent(), 'GET', '/v1/prices', randomUUID(), undefined, true)
    expect(proof.status).toBe(403)
    expect(proof.body.code).toBe('PROOF_INVALID')
    expect(proof.body.proofToken).toBeUndefined()
  })

  it('a call without an action id → 400 ACTION_ID_MISSING', async () => {
    const r = await call('GET', '/v1/prices', {})
    expect(r.status).toBe(400)
    expect(r.body.code).toBe('ACTION_ID_MISSING')
  })
})

// ---- the x401 client SDK (0.3.0) as the agent: it reads the PROOF-REQUEST, checks it, signs and posts the proof
describe('x401 v2: client SDK against server SDK over HTTP', () => {
  /** The wallet signer: Ed25519 over the input, the signature as hex (what Wallet BE returns). */
  const signerOf = (agent: Agent) => ({
    sign: async (input: string) => ({ signBlob: sign(null, Buffer.from(input, 'utf8'), agent.privateKey).toString('hex'), publicKey: agent.holderPublicKey }),
  })
  function walletOf(agent: Agent) {
    const posts: string[] = []
    // the proof endpoint is HTTPS in the PROOF-REQUEST; this test serves its path on the local server
    const toLocal = (async (url: string | URL, init?: RequestInit) => {
      posts.push(String(url))
      return fetch(`${base}${new URL(String(url)).pathname}`, init)
    }) as typeof fetch
    const wallet = new X401Wallet(
      { flow: 'auto', network: 'zetrix:testnet' },
      { signer: signerOf(agent), presentation: { createPresentation: async ({ holderDid }) => ({ holder: holderDid, verifiableCredential: ['<Agent Cert>'] }) }, fetch: toLocal },
    )
    return { wallet, posts }
  }
  // The wallet reads the service's card from the Registry; the client checks the challenge against it.
  const ctx = (agent: Agent, extra: Record<string, unknown> = {}) => ({ holderDid: agent.did, serviceDid: SERVICE_DID, serviceCard: agentCard, tool: 'GetPrices', ...extra })
  const failure = (p: Promise<unknown>) => p.then(() => { throw new Error('expected a failure') }, (e: unknown) => e as X401WalletError)

  it('Tier 0: answer() → proof → call; the kept token serves the next call with a new action id, no second proof', async () => {
    const agent = makeAgent()
    const { wallet, posts } = walletOf(agent)
    const id = wallet.newActionId()
    const first = await call('GET', '/v1/prices', { 'X401-ACTION-ID': id })
    expect(first.status).toBe(401)
    const out = await wallet.answer(first.headers.get('proof-request')!, ctx(agent, { call: { actionId: id } }))
    expect(out.version).toBe(2)
    if (out.version !== 2) return
    expect(out.response).toMatchObject({ tier: 0, expiresIn: 900, serviceDid: SERVICE_DID })
    expect((await call('GET', '/v1/prices', out.response.headers)).status).toBe(200)

    const kept = wallet.cachedServiceProof({ serviceDid: SERVICE_DID, holderDid: agent.did })!
    const next = await call('GET', '/v1/prices', { ...kept.headers, 'X401-ACTION-ID': wallet.newActionId() })
    expect(next.status).toBe(200)
    expect(next.body.agent).toMatchObject({ agentDid: agent.did, tier: 0 })
    expect(posts).toEqual([PROOF_ENDPOINT])
  })

  it('Tier 3: the client checks the amount, gets a single-use token; the reused token is refused as PROOF_TOKEN_INVALID', async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: true, policy: { dailyMax: 1000 } }])
    const agent = makeAgent()
    const { wallet } = walletOf(agent)
    const id = wallet.newActionId()
    const order = { total: '10.00' }
    const first = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id }, order)
    const out = await wallet.respondToServiceChallenge(first.headers.get('proof-request')!, ctx(agent, { tool: 'PlaceOrder', call: { actionId: id, amount: { value: '10.00', currency: 'MYR' } } }))
    expect(out).toMatchObject({ tier: 3, expiresIn: 120 })
    expect(out.headers['X401-ACTION-ID']).toBe(id)
    const ok = await call('POST', '/v1/orders', out.headers, order)
    expect(ok.status).toBe(200)
    expect(ok.body.agent).toMatchObject({ agentDid: agent.did, tier: 3, actionId: id })
    expect(wallet.cachedServiceProof({ serviceDid: SERVICE_DID, holderDid: agent.did })).toBeUndefined()

    const twice = await call('POST', '/v1/orders', out.headers, order)
    expect(wallet.isProofTokenRejected(twice.status, twice.body)).toBe(true)
  })

  it('Tier 3: a challenge for another amount is refused by the client before anything is signed or sent', async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: true, policy: { dailyMax: 1000 } }])
    const agent = makeAgent()
    const { wallet, posts } = walletOf(agent)
    const id = wallet.newActionId()
    const first = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id }, { total: '99.00' })
    const err = await failure(wallet.respondToServiceChallenge(first.headers.get('proof-request')!, ctx(agent, { tool: 'PlaceOrder', call: { actionId: id, amount: { value: '10.00', currency: 'MYR' } } })))
    expect(err.code).toBe('MALFORMED_PROOF_REQUEST')
    expect(posts).toHaveLength(0)
  })

  it('POLICY_BLOCKED from the service is PROOF_DENIED with the detail, next step "stop"', async () => {
    avg.state.policyTerms = JSON.stringify([{ tool: 'PlaceOrder', endpoint: '/v1/orders', enable: false, policy: { dailyMax: 1000 } }])
    const agent = makeAgent()
    const { wallet } = walletOf(agent)
    const id = wallet.newActionId()
    const first = await call('POST', '/v1/orders', { 'X401-ACTION-ID': id }, { total: '5.00' })
    const err = await failure(wallet.respondToServiceChallenge(first.headers.get('proof-request')!, ctx(agent, { tool: 'PlaceOrder', call: { actionId: id, amount: { value: '5.00', currency: 'MYR' } } })))
    expect(err.code).toBe('PROOF_DENIED')
    expect(err.info).toMatchObject({ status: 403, serviceCode: 'POLICY_BLOCKED', detail: 'TOOL_NOT_ENABLED', next: 'stop' })
  })

  it('a proof endpoint off the verified domain is refused, nothing sent', async () => {
    const agent = makeAgent()
    const { wallet, posts } = walletOf(agent)
    const id = wallet.newActionId()
    const first = await call('GET', '/v1/prices', { 'X401-ACTION-ID': id })
    const err = await failure(wallet.respondToServiceChallenge(first.headers.get('proof-request')!, ctx(agent, { verifiedEndpoints: ['https://other-service.test'] })))
    expect(err.code).toBe('PROOF_ENDPOINT_NOT_VERIFIED')
    expect(posts).toHaveLength(0)
  })
})
