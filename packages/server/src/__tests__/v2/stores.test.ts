import { describe, expect, it } from "vitest";
import { InMemoryActionLedger, InMemoryChallengeStore, InMemoryTokenStore, type ChallengeRecord, type TokenRecord } from "../../v2/stores.js";

const ch = (id: string, expiresAt: number): ChallengeRecord => ({
  challengeId: id,
  challenge: { challengeId: id },
  tool: "GetPrices",
  tier: 0,
  actionId: null,
  expiresAt,
});

const tok = (token: string, expiresAt: number): TokenRecord => ({
  token,
  challengeId: "c",
  tier: 0,
  agent: { agentDid: "did:zid:a", tier: 0, tool: "GetPrices", actionId: "x", challengeId: "c" },
  expiresAt,
});

describe("InMemoryChallengeStore", () => {
  it("keeps a challenge until it expires or is deleted", async () => {
    let now = 0;
    const s = new InMemoryChallengeStore(() => now);
    await s.put(ch("a", 100));
    await s.put(ch("b", 100));
    expect((await s.get("a"))?.challengeId).toBe("a");
    await s.delete("a");
    expect(await s.get("a")).toBeUndefined();
    now = 100;
    expect(await s.get("b")).toBeUndefined();
  });

  it("forgets expired challenges when new ones are put", async () => {
    let now = 0;
    const s = new InMemoryChallengeStore(() => now);
    await s.put(ch("a", 10));
    now = 60_001;
    await s.put(ch("b", 120_000));
    expect(s.size).toBe(1);
  });
});

describe("InMemoryTokenStore", () => {
  it("gets a token many times but takes it once", async () => {
    let now = 0;
    const s = new InMemoryTokenStore(() => now);
    await s.put(tok("t", 100));
    expect((await s.get("t"))?.token).toBe("t");
    expect((await s.get("t"))?.token).toBe("t");
    expect((await s.take("t"))?.token).toBe("t");
    expect(await s.take("t")).toBeUndefined();
    expect(await s.get("t")).toBeUndefined();
  });

  it("never returns an expired token", async () => {
    let now = 0;
    const s = new InMemoryTokenStore(() => now);
    await s.put(tok("t", 100));
    await s.put(tok("u", 100));
    now = 100;
    expect(await s.get("t")).toBeUndefined();
    expect(await s.take("u")).toBeUndefined();
    await s.put(tok("v", 500));
    expect(s.size).toBe(1);
  });
});

describe("InMemoryActionLedger", () => {
  it("lets an action id run once per agent, and forgets it after the retention time", async () => {
    let now = 0;
    const l = new InMemoryActionLedger(() => now);
    expect(await l.claim("did:a", "x", 1000)).toBe(true);
    expect(await l.claim("did:a", "x", 1000)).toBe(false);
    expect(await l.claim("did:b", "x", 1000)).toBe(true);
    now = 1000;
    expect(await l.claim("did:a", "x", 1000)).toBe(true);
    expect(await l.seen("x")).toBe(true);
    expect(await l.seen("y")).toBe(false);
  });

  it("does not let a crafted DID and action id collide with another pair", async () => {
    const l = new InMemoryActionLedger(() => 0);
    expect(await l.claim("did:a\nx", "y", 1000)).toBe(true);
    expect(await l.claim("did:a", "x\ny", 1000)).toBe(true);
  });

  it("purges old entries when it grows", async () => {
    let now = 0;
    const l = new InMemoryActionLedger(() => now);
    await l.claim("did:a", "1", 10);
    now = 60_001;
    await l.claim("did:a", "2", 10);
    expect(l.size).toBe(1);
  });
});
