import { describe, expect, it, vi } from "vitest";
import { parseCardPolicy, RegistryToolCatalog } from "../../v2/registry-card.js";
import { X401V2Error } from "../../v2/errors.js";
import { card, fakeWorld, jsonResponse, ownerSettings, REGISTRY_URL, SERVICE_DID } from "./helpers.js";

const cfg = { registryUrl: REGISTRY_URL, serviceDid: SERVICE_DID, timeoutMs: 5000, cacheSec: 60 };

describe("parseCardPolicy", () => {
  it("reads every tier's tools with their tier, endpoint and settings, and the recovery tools", () => {
    const r = parseCardPolicy(card(), SERVICE_DID);
    if (!r.ok) throw new Error(r.reason);
    expect(r.serviceVersion).toBe("1.0.0");
    expect(r.tools.get("GetPrices")).toEqual({ tool: "GetPrices", tier: 0, endpoint: "/v1/prices", settings: [] });
    expect(r.tools.get("Withdraw")?.tier).toBe(4);
    expect(r.recovery.has("ResetOwner")).toBe(true);
    expect(r.tools.has("ResetOwner")).toBe(false);
    expect(r.tools.get("PlaceOrder")?.settings).toEqual([
      { key: "dailyMax", kind: "number", currency: "MYR" },
      { key: "confirmEach", kind: "boolean" },
      { key: "channel", kind: "pickOne", options: ["web", "app"] },
      { key: "markets", kind: "pickMany", options: ["MY", "SG"] },
      { key: "note", kind: "text" },
      { key: "emails", kind: "textList", maxItems: 2 },
      { key: "startDate", kind: "date" },
    ]);
  });

  it("reads a number without a unit", () => {
    const s = { ...ownerSettings, properties: { n: { type: "number", description: "n" } }, required: ["n"] };
    const r = parseCardPolicy(card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: s }] }), SERVICE_DID);
    expect(r.ok && r.tools.get("T")?.settings).toEqual([{ key: "n", kind: "number" }]);
  });

  it.each([
    ["not an object", "nope"],
    ["no zetrix block", { name: "x" }],
    ["no policy (not Listed)", card({}, { policy: undefined })],
    ["another service's card", card({}, { didZid: { did: `did:zid:${"00".repeat(32)}` } })],
    ["a card that is not Listed", card({}, { listingState: "Suspended" })],
    ["a card that is not active", { ...card(), active: false }],
    ["a missing tier", (() => { const c = card(); delete (c.zetrix as { policy: Record<string, unknown> }).policy.tier2; return c; })()],
    ["a tier that is not a list", card({ tier1: {} })],
    ["a tool without a name", card({ tier1: [{ endpoint: "/x", description: "x" }] })],
    ["a tool without an endpoint", card({ tier1: [{ tool: "X", description: "x" }] })],
    ["a tool listed twice", card({ tier1: [{ tool: "GetPrices", endpoint: "/p", description: "p" }] })],
    ["an unknown setting type", card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: { ...ownerSettings, properties: { x: { type: "integer" } }, required: ["x"] } }] })],
    ["a currency without a code", card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: { ...ownerSettings, properties: { x: { type: "number", "x-unit": "currency" } }, required: ["x"] } }] })],
    ["a pick list without options", card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: { ...ownerSettings, properties: { x: { type: "array", items: { type: "string", enum: [] }, uniqueItems: true } }, required: ["x"] } }] })],
    ["an array of numbers", card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: { ...ownerSettings, properties: { x: { type: "array", items: { type: "number" } } }, required: ["x"] } }] })],
    ["settings that are not a schema", card({ tier3: [{ tool: "T", endpoint: "/t", description: "t", ownerSettings: { type: "object", properties: [] } }] })],
    ["a no serviceVersion", card({ serviceVersion: "" })],
  ])("refuses %s", (_n, body) => {
    const r = parseCardPolicy(body, SERVICE_DID);
    expect(r.ok).toBe(false);
  });
});

describe("RegistryToolCatalog", () => {
  it("reads the card by did with no key, and caches a good answer", async () => {
    const w = fakeWorld();
    let now = 1_000_000;
    const cat = new RegistryToolCatalog(cfg, { fetch: w.fetch as typeof fetch, now: () => now });
    expect(await cat.lookup("GetPrices")).toEqual({ kind: "tool", tool: { tool: "GetPrices", tier: 0, endpoint: "/v1/prices", settings: [] } });
    expect(await cat.lookup("ResetOwner")).toEqual({ kind: "recovery" });
    expect(await cat.lookup("Nope")).toEqual({ kind: "unknown" });
    expect(w.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = w.fetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${REGISTRY_URL}/v1/entries/by-did/${SERVICE_DID}/agent-card.json`);
    expect(init.method).toBe("GET");
    expect(init.redirect).toBe("error");
    expect((init.headers as Record<string, string>).authorization).toBeUndefined();
    now += 61_000;
    await cat.lookup("GetPrices");
    expect(w.fetch).toHaveBeenCalledTimes(2);
  });

  it("asks every time with cacheSec 0", async () => {
    const w = fakeWorld();
    const cat = new RegistryToolCatalog({ ...cfg, cacheSec: 0 }, { fetch: w.fetch as typeof fetch });
    await cat.lookup("GetPrices");
    await cat.lookup("GetPrices");
    expect(w.fetch).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["404 (not Listed)", () => jsonResponse(404, { code: "NOT_FOUND" })],
    ["500", () => jsonResponse(500, {})],
    ["a bad card", () => jsonResponse(200, { zetrix: {} })],
    ["not JSON", () => new Response("<html>", { status: 200 })],
  ])("fails closed with REGISTRY_UNAVAILABLE on %s, and never caches the failure", async (_n, reply) => {
    const f = vi.fn(async () => reply());
    const cat = new RegistryToolCatalog(cfg, { fetch: f as unknown as typeof fetch });
    await expect(cat.lookup("GetPrices")).rejects.toMatchObject({ code: "REGISTRY_UNAVAILABLE", status: 503 });
    await expect(cat.lookup("GetPrices")).rejects.toBeInstanceOf(X401V2Error);
    expect(f).toHaveBeenCalledTimes(2);
  });

  it("fails closed when the Registry cannot be reached", async () => {
    const f = vi.fn(async () => { throw new TypeError("fetch failed"); });
    const cat = new RegistryToolCatalog(cfg, { fetch: f as unknown as typeof fetch });
    await expect(cat.lookup("GetPrices")).rejects.toMatchObject({ code: "REGISTRY_UNAVAILABLE" });
  });

  it("never uses an old answer after its time when the Registry then fails", async () => {
    const w = fakeWorld();
    let now = 0;
    const cat = new RegistryToolCatalog(cfg, { fetch: w.fetch as typeof fetch, now: () => now });
    await cat.lookup("GetPrices");
    w.cardStatus = 503;
    now += 60_001;
    await expect(cat.lookup("GetPrices")).rejects.toMatchObject({ code: "REGISTRY_UNAVAILABLE" });
  });
});
