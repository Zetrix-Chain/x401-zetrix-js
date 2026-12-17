/**
 * x401 wallet/holder SDK configuration (Part B — client).
 *
 * The client only needs the OID4VP backend base URL and the (optional) header names.
 * See docs/06-configuration.md.
 */

/**
 * Known Zetrix networks → their OID4VP verifier base URL. Selecting a `network` on the
 * config resolves `oid4vpBaseUrl` from this map; an explicit `oid4vpBaseUrl` still wins.
 */
export const ZETRIX_OID4VP_URLS = {
  "zetrix:testnet": "https://zid-oid4vp-sandbox.zetrix.com/api",
  "zetrix:mainnet": "https://zid-oid4vp.zetrix.com/api",
} as const;

/** A supported Zetrix network identifier. */
export type ZetrixNetwork = keyof typeof ZETRIX_OID4VP_URLS;

export interface X401WalletConfig {
  /**
   * REQUIRED unless `network` is set — OID4VP verifier base URL,
   * e.g. https://zid-oid4vp-sandbox.zetrix.com/api. Overrides `network` when both are given.
   */
  oid4vpBaseUrl?: string;
  /**
   * optional — a Zetrix network whose default OID4VP base URL is used when `oid4vpBaseUrl`
   * is not given: `zetrix:testnet` → sandbox, `zetrix:mainnet` → production.
   */
  network?: ZetrixNetwork;
  /** optional — challenge header name (default "PROOF-REQUEST") */
  proofRequestHeader?: string;
  /** optional — result header name (default "PROOF-RESPONSE") */
  proofResponseHeader?: string;
  /** optional — OID4VP backend request timeout in milliseconds (default 30000) */
  oid4vpTimeoutMs?: number;
  /**
   * optional — which x401 flow this wallet answers (default "oid4vp"):
   * "oid4vp" = version 1 only (OID4VP verifier); "service-verified" = version 2 only (the service's proof endpoint,
   * AVG behind it; no OID4VP URL needed); "auto" = by the PROOF-REQUEST's x401Version.
   */
  flow?: X401Flow;
  /** optional — action id request header name, version 2 (default "X401-ACTION-ID") */
  actionIdHeader?: string;
  /** optional — proof endpoint POST timeout in milliseconds, version 2 (default 15000) */
  proofPostTimeoutMs?: number;
}

export type X401Flow = "oid4vp" | "service-verified" | "auto";
const FLOWS: readonly X401Flow[] = ["oid4vp", "service-verified", "auto"];

export const DEFAULT_PROOF_REQUEST_HEADER = "PROOF-REQUEST";
export const DEFAULT_PROOF_RESPONSE_HEADER = "PROOF-RESPONSE";
export const DEFAULT_OID4VP_TIMEOUT_MS = 30000;
export const DEFAULT_ACTION_ID_HEADER = "X401-ACTION-ID";
export const DEFAULT_PROOF_POST_TIMEOUT_MS = 15000;

/**
 * {@link X401WalletConfig} with defaults applied; `network` is resolved into `oid4vpBaseUrl` and dropped.
 * `oid4vpBaseUrl` is "" only for the "service-verified" flow without an OID4VP verifier.
 */
export type ResolvedX401WalletConfig = Required<Omit<X401WalletConfig, "network">>;

function resolvePositiveNumber(value: number | undefined, field: string, fallback: number): number {
  if (value === undefined) {
    return fallback;
  }
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`x401 wallet config: "${field}" must be a finite positive number`);
  }
  return value;
}

/** An HTTP header name (RFC 9110 token). */
function resolveHeaderName(value: string | undefined, field: string, fallback: string): string {
  if (value === undefined) return fallback;
  if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(value)) throw new Error(`x401 wallet config: "${field}" must be an HTTP header name`);
  return value;
}

/** A timer delay: a whole number of milliseconds that AbortSignal.timeout accepts (1 to 2^31 - 1). */
function resolveTimerMs(value: number | undefined, field: string, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value <= 0 || value > 2_147_483_647) {
    throw new Error(`x401 wallet config: "${field}" must be a whole number of milliseconds, 1 to 2147483647`);
  }
  return value;
}

/**
 * Resolve the OID4VP base URL: an explicit `oid4vpBaseUrl` wins; otherwise derive it from
 * `network`. Throws if neither is usable or `network` is not a known Zetrix network.
 */
function resolveOid4vpBaseUrl(cfg: Pick<X401WalletConfig, "oid4vpBaseUrl" | "network">): string {
  if (cfg.oid4vpBaseUrl && cfg.oid4vpBaseUrl.trim() !== "") {
    return cfg.oid4vpBaseUrl;
  }
  if (cfg.network !== undefined) {
    // Own-property check: a bracket lookup like ZETRIX_OID4VP_URLS["__proto__"] / ["toString"]
    // would otherwise return an inherited value and slip past an `=== undefined` guard.
    if (!Object.prototype.hasOwnProperty.call(ZETRIX_OID4VP_URLS, cfg.network)) {
      throw new Error(
        `x401 wallet config: "network" must be one of ${Object.keys(ZETRIX_OID4VP_URLS).join(", ")}`,
      );
    }
    return ZETRIX_OID4VP_URLS[cfg.network];
  }
  throw new Error('x401 wallet config: provide "network" or a non-blank "oid4vpBaseUrl"');
}

/**
 * Validate and normalise an {@link X401WalletConfig}, applying defaults.
 *
 * Throws if neither `oid4vpBaseUrl` nor a valid `network` is provided, or if
 * `oid4vpTimeoutMs` is not finite/positive.
 */
export function defineConfig(cfg: X401WalletConfig): ResolvedX401WalletConfig {
  const flow = cfg.flow ?? "oid4vp";
  if (!FLOWS.includes(flow)) throw new Error(`x401 wallet config: "flow" must be one of ${FLOWS.join(", ")}`);
  const noVerifier = flow === "service-verified" && !(cfg.oid4vpBaseUrl && cfg.oid4vpBaseUrl.trim() !== "") && cfg.network === undefined;
  return {
    flow,
    actionIdHeader: resolveHeaderName(cfg.actionIdHeader, "actionIdHeader", DEFAULT_ACTION_ID_HEADER),
    proofPostTimeoutMs: resolveTimerMs(cfg.proofPostTimeoutMs, "proofPostTimeoutMs", DEFAULT_PROOF_POST_TIMEOUT_MS),
    oid4vpBaseUrl: noVerifier ? "" : resolveOid4vpBaseUrl(cfg),
    proofRequestHeader: cfg.proofRequestHeader ?? DEFAULT_PROOF_REQUEST_HEADER,
    proofResponseHeader: cfg.proofResponseHeader ?? DEFAULT_PROOF_RESPONSE_HEADER,
    oid4vpTimeoutMs: resolvePositiveNumber(cfg.oid4vpTimeoutMs, "oid4vpTimeoutMs", DEFAULT_OID4VP_TIMEOUT_MS),
  };
}
