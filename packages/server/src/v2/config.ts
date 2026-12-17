/**
 * Configuration of the x401 v2 service verifier. Secrets (`avgApiKey`) come from the environment or a secret
 * manager at run time; never hard-code them.
 */

import { DEFAULT_PROOF_REQUEST_HEADER, DEFAULT_PROOF_RESPONSE_HEADER } from "../config.js";

export interface X401ServiceConfig {
  /** REQUIRED: AVG base URL (Hosted AVG, or your Local AVG). https, or http on localhost only. */
  avgUrl: string;
  /** Hosted AVG API key, sent as `Authorization: Bearer`. Leave out for a Local AVG. */
  avgApiKey?: string;
  /** The verdict `iss` to expect. Default: `avgUrl`. Set it when AVG's public address differs from the one you call. */
  avgIssuer?: string;
  /** REQUIRED: the verdict `aud` to expect: your service id (Hosted AVG) or the service name in the Local AVG config. */
  audience: string;
  /** REQUIRED: your service's did:zid. The SDK reads your agent card by it and checks it in every verdict. */
  serviceDid: string;
  /** REQUIRED: Zetrix Registry base URL. The SDK reads your tools and tiers from your agent card there. */
  registryUrl: string;
  /** REQUIRED: absolute https URL of your proof endpoint, on your verified domain. */
  proofEndpoint: string;
  /** Tier 0 proof token lifetime in seconds, 300 to 1800 (default 900). */
  tier0TokenTtlSec?: number;
  /** AVG request timeout in ms (default 10000). */
  avgTimeoutMs?: number;
  /** Registry request timeout in ms (default 5000). */
  registryTimeoutMs?: number;
  /** How long a good agent card is reused, in seconds, 0 to 3600 (default 60). */
  registryCacheSec?: number;
  /** How long AVG's verdict keys are reused, in seconds (default 300). An unknown kid fetches them again. */
  jwksCacheSec?: number;
  /** How long the in-memory ledger remembers an action id, in seconds (default 86400). */
  actionRetentionSec?: number;
  proofRequestHeader?: string;
  proofResponseHeader?: string;
  /** Action id request header (default `X401-ACTION-ID`). */
  actionIdHeader?: string;
}

export const DEFAULT_ACTION_ID_HEADER = "X401-ACTION-ID";
export const DEFAULT_TIER0_TOKEN_TTL_SEC = 900;
export const TIER0_TOKEN_TTL_RANGE = { min: 300, max: 1800 } as const;
/** Tier 1 to 4 proof tokens live 2 minutes (contract §11). */
export const TIER_N_TOKEN_TTL_SEC = 120;

export interface ResolvedServiceConfig {
  avgUrl: string;
  avgApiKey?: string;
  avgIssuer: string;
  audience: string;
  serviceDid: string;
  registryUrl: string;
  proofEndpoint: string;
  tier0TokenTtlSec: number;
  avgTimeoutMs: number;
  registryTimeoutMs: number;
  registryCacheSec: number;
  jwksCacheSec: number;
  actionRetentionSec: number;
  proofRequestHeader: string;
  proofResponseHeader: string;
  actionIdHeader: string;
}

export const DID_ZID = /^did:zid:[0-9a-f]{64}$/;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function fail(field: string, rule: string): never {
  throw new Error(`x401 service config: "${field}" ${rule}`);
}

function baseUrl(value: string | undefined, field: string): string {
  let u: URL;
  try {
    u = new URL(value ?? "");
  } catch {
    fail(field, "must be an absolute URL");
  }
  if (!(u.protocol === "https:" || (u.protocol === "http:" && LOCAL_HOSTS.has(u.hostname)))) {
    fail(field, "must be https (http only on localhost)");
  }
  return u.toString().replace(/\/+$/, "");
}

function nonBlank(value: string | undefined, field: string): string {
  if (typeof value !== "string" || value.trim() === "") fail(field, "is required and must not be blank");
  return value;
}

function intIn(value: number | undefined, field: string, min: number, max: number, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) fail(field, `must be a whole number from ${min} to ${max}`);
  return value;
}

export function defineServiceConfig(cfg: X401ServiceConfig): ResolvedServiceConfig {
  const avgUrl = baseUrl(cfg.avgUrl, "avgUrl");
  const proofEndpoint = nonBlank(cfg.proofEndpoint, "proofEndpoint");
  let pe: URL;
  try {
    pe = new URL(proofEndpoint);
  } catch {
    fail("proofEndpoint", "must be an absolute URL");
  }
  if (pe.protocol !== "https:") fail("proofEndpoint", "must be https");
  if (!DID_ZID.test(cfg.serviceDid ?? "")) fail("serviceDid", "must be did:zid: and 64 lower-case hex characters");
  if (cfg.avgApiKey !== undefined) nonBlank(cfg.avgApiKey, "avgApiKey");
  return {
    avgUrl,
    ...(cfg.avgApiKey !== undefined ? { avgApiKey: cfg.avgApiKey } : {}),
    avgIssuer: cfg.avgIssuer !== undefined ? nonBlank(cfg.avgIssuer, "avgIssuer") : avgUrl,
    audience: nonBlank(cfg.audience, "audience"),
    serviceDid: cfg.serviceDid,
    registryUrl: baseUrl(cfg.registryUrl, "registryUrl"),
    proofEndpoint,
    tier0TokenTtlSec: intIn(cfg.tier0TokenTtlSec, "tier0TokenTtlSec", TIER0_TOKEN_TTL_RANGE.min, TIER0_TOKEN_TTL_RANGE.max, DEFAULT_TIER0_TOKEN_TTL_SEC),
    avgTimeoutMs: intIn(cfg.avgTimeoutMs, "avgTimeoutMs", 1, 120_000, 10_000),
    registryTimeoutMs: intIn(cfg.registryTimeoutMs, "registryTimeoutMs", 1, 60_000, 5_000),
    registryCacheSec: intIn(cfg.registryCacheSec, "registryCacheSec", 0, 3600, 60),
    jwksCacheSec: intIn(cfg.jwksCacheSec, "jwksCacheSec", 0, 86_400, 300),
    actionRetentionSec: intIn(cfg.actionRetentionSec, "actionRetentionSec", 1, 400 * 86_400, 86_400),
    proofRequestHeader: nonBlank(cfg.proofRequestHeader ?? DEFAULT_PROOF_REQUEST_HEADER, "proofRequestHeader"),
    proofResponseHeader: nonBlank(cfg.proofResponseHeader ?? DEFAULT_PROOF_RESPONSE_HEADER, "proofResponseHeader"),
    actionIdHeader: nonBlank(cfg.actionIdHeader ?? DEFAULT_ACTION_ID_HEADER, "actionIdHeader"),
  };
}
