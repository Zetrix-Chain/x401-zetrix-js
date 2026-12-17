# x401-zetrix-js

Node.js/TypeScript SDKs for the **x401 identity-proof protocol** on the Zetrix blockchain —
**two packages, one per side of the flow**:

- **Part A — resource server** (`x401-zetrix-server`): lets any Node API require and verify
  an x401 proof — **challenge** (mint a verification request → `401 Proof-Required` +
  `PROOF-REQUEST`) and **verify** (parse the `PROOF-RESPONSE` → HMAC + freshness + session
  binding + status).
- **Part B — wallet/holder** (`x401-zetrix-client`): lets a wallet **answer** a
  `PROOF-REQUEST` — parse it, fetch the DCQL, build the VP (delegated), holder-binding sign
  (delegated), submit, and package the `PROOF-RESPONSE`.

**Two flows.** Version 1 (above) uses the Zetrix OID4VP backend and an HMAC-signed result.
Version 2, from 0.3.0, is the service-verified flow: the service gets the challenge and a signed
verdict from the Agent Verification Gateway (AVG), checks it against its own agent card in the
Zetrix Registry, and issues proof tokens; the wallet answers the service's proof endpoint. Both
flows are in both packages; version 1 is unchanged.

Payment (x402) is a separate SDK. The server never talks to the wallet, HSM, or Facilitator.

## Packages

| Package | npm name | Role |
|---|---|---|
| [`packages/server`](packages/server) | `x401-zetrix-server` | Part A — RS verifier: config, models, OID4VP client, challenge builder, verify, web adapters (Express/Fastify/generic); v2 service verifier (AVG verdict, proof endpoint, proof tokens, Registry tool catalog) |
| [`packages/client`](packages/client) | `x401-zetrix-client` | Part B — wallet/holder: config, models, injected signer/VC provider, OID4VP wallet client, VP builder, proof-response packaging; v2 service-verified flow (proof endpoint, proof JWS, proof tokens) |
| [`packages/integration`](packages/integration) | `x401-zetrix-integration` (private) | End-to-end tests for both SDKs: v1 against a mock OID4VP backend, v2 service flow and the shared test vectors |

## Documentation

See [`docs/`](docs/) for the full documentation set. Start with [`docs/README.md`](docs/README.md).

Version 1 of the **wire contract** ([`docs/08-wire-contract.md`](docs/08-wire-contract.md),
§1 to §6, locked) MUST stay byte-identical with the Java repo (`x401-zetrix-java`) across all
four Node/Java × server/client implementations. Version 2 (§7 to §15) is a draft and is in this
SDK only for now; its shared test vectors are in [`docs/vectors/`](docs/vectors/).

## Requirements

- Node.js ≥ 18 (built-in `fetch`, `node:crypto`)
- pnpm ≥ 8

## Setup

```bash
pnpm install
pnpm build
```

