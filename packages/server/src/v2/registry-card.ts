/**
 * The service's tools and tiers, read from its agent card in the Zetrix Registry (`zetrix.policy`), the same
 * card AVG reads its tier rules from. `GET {registry}/v1/entries/by-did/{did}/agent-card.json`, no key.
 *
 * Fail closed: the Registry unreachable, late, an error, a card that is not exactly the documented shape, or a
 * service that is not Listed (no card or no policy) gives REGISTRY_UNAVAILABLE and no challenge is made. A good
 * answer is reused for `cacheSec` seconds; a failure is never cached and an old answer is never used after its time.
 */

import { X401V2Error, X401V2ErrorCode } from "./errors.js";

export type Tier = 0 | 1 | 2 | 3 | 4;
export type SettingKind = "number" | "boolean" | "pickOne" | "pickMany" | "text" | "textList" | "date";

/** One owner setting of a tool, from the card's JSON Schema. */
export interface SettingSpec {
  key: string;
  kind: SettingKind;
  options?: string[];
  maxItems?: number;
  currency?: string;
}

export interface CatalogTool {
  tool: string;
  tier: Tier;
  endpoint: string;
  settings: SettingSpec[];
}

export type ToolLookup = { kind: "tool"; tool: CatalogTool } | { kind: "recovery" } | { kind: "unknown" };

export type CardPolicyRead =
  | { ok: true; serviceVersion: string; tools: Map<string, CatalogTool>; recovery: Set<string> }
  | { ok: false; reason: string };

const TIERS: readonly Tier[] = [0, 1, 2, 3, 4];

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStringList = (v: unknown): v is string[] => Array.isArray(v) && v.every((s) => typeof s === "string");

/** One property of the owner settings schema → a setting, or a reason it cannot be read. */
function readSetting(key: string, p: unknown): SettingSpec | string {
  if (!isRecord(p)) return `setting ${key} is not an object`;
  switch (p.type) {
    case "number": {
      if (p["x-unit"] === undefined) return { key, kind: "number" };
      if (p["x-unit"] !== "currency" || typeof p["x-currency"] !== "string" || p["x-currency"] === "") {
        return `setting ${key} has a unit without a currency`;
      }
      return { key, kind: "number", currency: p["x-currency"] };
    }
    case "boolean":
      return { key, kind: "boolean" };
    case "string":
      if (p.enum !== undefined) {
        return isStringList(p.enum) && p.enum.length > 0 ? { key, kind: "pickOne", options: p.enum } : `setting ${key} has no options`;
      }
      return p.format === "date" ? { key, kind: "date" } : { key, kind: "text" };
    case "array": {
      if (!isRecord(p.items) || p.items.type !== "string") return `setting ${key} is not a list of text`;
      if (p.items.enum !== undefined) {
        return isStringList(p.items.enum) && p.items.enum.length > 0
          ? { key, kind: "pickMany", options: p.items.enum }
          : `setting ${key} has no options`;
      }
      return typeof p.maxItems === "number" ? { key, kind: "textList", maxItems: p.maxItems } : { key, kind: "textList" };
    }
    default:
      return `setting ${key} has an unknown type`;
  }
}

function readSettings(schema: unknown): SettingSpec[] | string {
  if (schema === undefined) return [];
  if (!isRecord(schema) || schema.type !== "object" || !isRecord(schema.properties)) return "owner settings are not a JSON Schema object";
  const out: SettingSpec[] = [];
  for (const [key, p] of Object.entries(schema.properties)) {
    const s = readSetting(key, p);
    if (typeof s === "string") return s;
    out.push(s);
  }
  return out;
}

/** Read `zetrix.policy` of an agent card into the tool catalogue. Pure. */
export function parseCardPolicy(card: unknown, serviceDid: string): CardPolicyRead {
  if (!isRecord(card) || !isRecord(card.zetrix)) return { ok: false, reason: "the card has no zetrix block" };
  const z = card.zetrix;
  if (!isRecord(z.didZid) || z.didZid.did !== serviceDid) return { ok: false, reason: "the card is for another service" };
  if (z.listingState !== "Listed" || card.active === false) return { ok: false, reason: "the service is not Listed" };
  const policy = z.policy;
  if (!isRecord(policy)) return { ok: false, reason: "the card has no policy (the service is not Listed with tools)" };
  if (typeof policy.serviceVersion !== "string" || policy.serviceVersion === "") return { ok: false, reason: "the policy has no serviceVersion" };
  const tools = new Map<string, CatalogTool>();
  const recovery = new Set<string>();
  const seen = (name: string) => tools.has(name) || recovery.has(name);
  const lists: [Tier | "recovery", unknown][] = [...TIERS.map((t) => [t, policy[`tier${t}`]] as [Tier, unknown]), ["recovery", policy.recovery]];
  for (const [tier, list] of lists) {
    if (!Array.isArray(list)) return { ok: false, reason: `tier ${tier} is not a list` };
    for (const item of list) {
      if (!isRecord(item) || typeof item.tool !== "string" || item.tool === "") return { ok: false, reason: `a tool in tier ${tier} has no name` };
      if (typeof item.endpoint !== "string" || item.endpoint === "") return { ok: false, reason: `tool ${item.tool} has no endpoint` };
      if (seen(item.tool)) return { ok: false, reason: `tool ${item.tool} is listed twice` };
      if (tier === "recovery") {
        recovery.add(item.tool);
        continue;
      }
      const settings = readSettings(item.ownerSettings);
      if (typeof settings === "string") return { ok: false, reason: `tool ${item.tool}: ${settings}` };
      tools.set(item.tool, { tool: item.tool, tier, endpoint: item.endpoint, settings });
    }
  }
  return { ok: true, serviceVersion: policy.serviceVersion, tools, recovery };
}

export interface RegistryCatalogConfig {
  registryUrl: string;
  serviceDid: string;
  timeoutMs: number;
  cacheSec: number;
}

export interface CatalogDeps {
  fetch?: typeof fetch;
  now?: () => number;
}

type Good = Extract<CardPolicyRead, { ok: true }>;

export class RegistryToolCatalog {
  private readonly cfg: RegistryCatalogConfig;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private cached?: { read: Good; expiresAt: number };
  private inFlight?: Promise<Good>;

  constructor(cfg: RegistryCatalogConfig, deps: CatalogDeps = {}) {
    this.cfg = cfg;
    this.fetchFn = deps.fetch ?? ((...a) => fetch(...a));
    this.now = deps.now ?? Date.now;
  }

  /** Find a tool on the card. Throws REGISTRY_UNAVAILABLE when the card cannot be read. */
  async lookup(tool: string): Promise<ToolLookup> {
    const read = await this.read();
    const t = read.tools.get(tool);
    if (t) return { kind: "tool", tool: t };
    return read.recovery.has(tool) ? { kind: "recovery" } : { kind: "unknown" };
  }

  private read(): Promise<Good> {
    if (this.cached && this.cached.expiresAt > this.now()) return Promise.resolve(this.cached.read);
    this.cached = undefined;
    // Calls that arrive while the card is being read share that one read.
    if (!this.inFlight) this.inFlight = this.fetchCard().finally(() => (this.inFlight = undefined));
    return this.inFlight;
  }

  private async fetchCard(): Promise<Good> {
    const unavailable = (why: string): never => {
      throw new X401V2Error(X401V2ErrorCode.REGISTRY_UNAVAILABLE, "The service's tool list cannot be read", {}, { internal: `Registry: ${why}` });
    };
    let body: unknown;
    try {
      const res = await this.fetchFn(`${this.cfg.registryUrl}/v1/entries/by-did/${this.cfg.serviceDid}/agent-card.json`, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(this.cfg.timeoutMs),
      });
      if (res.status !== 200) unavailable(`the Registry answered ${res.status}`);
      body = await res.json();
    } catch (e) {
      if (e instanceof X401V2Error) throw e;
      unavailable("the Registry could not be read");
    }
    const read = parseCardPolicy(body, this.cfg.serviceDid);
    if (!read.ok) return unavailable(read.reason);
    if (this.cfg.cacheSec > 0) this.cached = { read, expiresAt: this.now() + this.cfg.cacheSec * 1000 };
    return read;
  }
}
