/**
 * State the v2 service verifier keeps: the challenges it issued, the proof tokens it gave, and the action ids
 * that already ran. The in-memory stores are process-local; a service with more than one instance supplies
 * shared ones (for example Redis) through these interfaces. `take` and `claim` must be atomic there.
 */

import type { Tier } from "./registry-card.js";

/** A spend call's amount, as the service passes it for the challenge (Tier 3 and 4). */
export type CallAmount = { value: string; currency: string } | { valued: false };

/** Who the agent is and what the call was, as the service gets it when a call is let through. */
export interface AgentInfo {
  agentDid: string;
  ownerDid?: string;
  credentialLevel?: string;
  idIssuer?: string;
  /** The shared claims, grouped by credential, as the verdict gives them. */
  claims?: Record<string, unknown>;
  tier: Tier;
  tool: string;
  actionId: string;
  /** The challenge the proof answered (also the verdict id, for the action log). */
  challengeId: string;
  /** Tier 1 to 4: the owner's settings of this tool from the PolicyVC, checked against the card. */
  policy?: Record<string, unknown>;
  /** Tier 1 to 4: the service version the PolicyVC was built from. */
  serviceVersion?: string;
}

export interface ChallengeRecord {
  challengeId: string;
  /** The challenge exactly as AVG returned it. */
  challenge: Record<string, unknown>;
  tool: string;
  tier: Tier;
  actionId: string | null;
  amount?: CallAmount;
  destination?: string;
  /** Epoch ms. */
  expiresAt: number;
}

export interface TokenRecord {
  token: string;
  challengeId: string;
  tier: Tier;
  agent: AgentInfo;
  /** Tier 1 to 4: the call the token is for. */
  tool?: string;
  actionId?: string;
  amount?: CallAmount;
  destination?: string;
  /** Epoch ms. */
  expiresAt: number;
}

export interface ChallengeStore {
  put(record: ChallengeRecord): Promise<void>;
  get(challengeId: string): Promise<ChallengeRecord | undefined>;
  delete(challengeId: string): Promise<void>;
}

export interface TokenStore {
  put(record: TokenRecord): Promise<void>;
  /** Read a token without using it up (Tier 0). */
  get(token: string): Promise<TokenRecord | undefined>;
  /** Read and remove a token in one step (Tier 1 to 4, single use). */
  take(token: string): Promise<TokenRecord | undefined>;
}

export interface ActionLedger {
  /** Record that this agent ran this action id. `false` if it already had. Atomic. */
  claim(agentDid: string, actionId: string, retentionMs: number): Promise<boolean>;
  /** Whether any agent already ran this action id (a UUID the wallet makes; checked before a challenge, when the agent is not known yet). */
  seen(actionId: string): Promise<boolean>;
}

const SWEEP_EVERY_MS = 60_000;
/** Default most entries an in-memory store keeps. When full, expired entries go first, then the oldest. */
export const DEFAULT_MAX_STORE_ENTRIES = 100_000;

export interface InMemoryStoreOptions {
  /** Most entries kept (default 100000). Bounds memory when many calls come without a proof. */
  maxEntries?: number;
}

/** A process-local map with an expiry per entry, swept at most once per minute (reads never return an expired entry). */
class ExpiringMap<V extends { expiresAt: number }> {
  private readonly map = new Map<string, V>();
  private lastSweep = 0;

  constructor(
    private readonly now: () => number,
    private readonly maxEntries: number = DEFAULT_MAX_STORE_ENTRIES,
  ) {}

  get size(): number {
    return this.map.size;
  }

  set(key: string, value: V): void {
    this.sweep();
    this.map.delete(key);
    if (this.map.size >= this.maxEntries) {
      this.sweep(true);
      // still full: drop the oldest (a Map keeps insertion order)
      while (this.map.size >= this.maxEntries) this.map.delete(this.map.keys().next().value as string);
    }
    this.map.set(key, value);
  }

  get(key: string): V | undefined {
    const v = this.map.get(key);
    if (v === undefined) return undefined;
    if (v.expiresAt <= this.now()) {
      this.map.delete(key);
      return undefined;
    }
    return v;
  }

  delete(key: string): void {
    this.map.delete(key);
  }

  private sweep(force = false): void {
    const now = this.now();
    if (!force && now - this.lastSweep < SWEEP_EVERY_MS) return;
    this.lastSweep = now;
    for (const [k, v] of this.map) if (v.expiresAt <= now) this.map.delete(k);
  }
}

export class InMemoryChallengeStore implements ChallengeStore {
  private readonly m: ExpiringMap<ChallengeRecord>;
  constructor(now: () => number = Date.now, opts: InMemoryStoreOptions = {}) {
    this.m = new ExpiringMap(now, opts.maxEntries);
  }
  get size(): number {
    return this.m.size;
  }
  async put(r: ChallengeRecord): Promise<void> {
    this.m.set(r.challengeId, r);
  }
  async get(id: string): Promise<ChallengeRecord | undefined> {
    return this.m.get(id);
  }
  async delete(id: string): Promise<void> {
    this.m.delete(id);
  }
}

export class InMemoryTokenStore implements TokenStore {
  private readonly m: ExpiringMap<TokenRecord>;
  constructor(now: () => number = Date.now, opts: InMemoryStoreOptions = {}) {
    this.m = new ExpiringMap(now, opts.maxEntries);
  }
  get size(): number {
    return this.m.size;
  }
  async put(r: TokenRecord): Promise<void> {
    this.m.set(r.token, r);
  }
  async get(token: string): Promise<TokenRecord | undefined> {
    return this.m.get(token);
  }
  async take(token: string): Promise<TokenRecord | undefined> {
    const r = this.m.get(token);
    this.m.delete(token);
    return r;
  }
}

export class InMemoryActionLedger implements ActionLedger {
  private readonly m: ExpiringMap<{ expiresAt: number }>;
  private readonly ids: ExpiringMap<{ expiresAt: number }>;
  private readonly now: () => number;
  /**
   * When full, the oldest action ids are forgotten first: an action id older than that could run again. Size
   * `maxEntries` above the number of actions expected within `actionRetentionSec`, or use a shared ledger.
   */
  constructor(now: () => number = Date.now, opts: InMemoryStoreOptions = {}) {
    this.now = now;
    this.m = new ExpiringMap(now, opts.maxEntries);
    this.ids = new ExpiringMap(now, opts.maxEntries);
  }
  get size(): number {
    return this.m.size;
  }
  /** JSON of the pair, so no DID and action id can be crafted to collide with another pair. */
  private static key(agentDid: string, actionId: string): string {
    return JSON.stringify([agentDid, actionId]);
  }
  async claim(agentDid: string, actionId: string, retentionMs: number): Promise<boolean> {
    const k = InMemoryActionLedger.key(agentDid, actionId);
    if (this.m.get(k)) return false;
    const expiresAt = this.now() + retentionMs;
    this.m.set(k, { expiresAt });
    this.ids.set(actionId, { expiresAt });
    return true;
  }
  async seen(actionId: string): Promise<boolean> {
    return this.ids.get(actionId) !== undefined;
  }
}
