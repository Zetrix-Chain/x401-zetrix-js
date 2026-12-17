import { describe, expect, it } from "vitest";
import { checkPolicyTerms } from "../../v2/policy-check.js";
import { parseCardPolicy, type CatalogTool } from "../../v2/registry-card.js";
import { card, goodValues, SERVICE_DID } from "./helpers.js";

const parsed = parseCardPolicy(card(), SERVICE_DID);
if (!parsed.ok) throw new Error(parsed.reason);
const placeOrder = parsed.tools.get("PlaceOrder") as CatalogTool;
const withdraw = parsed.tools.get("Withdraw") as CatalogTool;

const terms = (tools: unknown[]): string => JSON.stringify(tools);
const entry = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  tool: "PlaceOrder",
  endpoint: "/v1/orders",
  enable: true,
  policy: { ...goodValues },
  ...over,
});

describe("checkPolicyTerms", () => {
  it("passes an enabled tool with every setting of the right type, and returns the owner's values", () => {
    const r = checkPolicyTerms(terms([entry()]), placeOrder);
    expect(r).toEqual({ ok: true, values: goodValues });
  });

  it("passes a tool with no settings", () => {
    expect(checkPolicyTerms(terms([{ tool: "Withdraw", endpoint: "/v1/withdraw", enable: true }]), withdraw)).toEqual({ ok: true, values: {} });
  });

  it("ignores keys the card does not list", () => {
    expect(checkPolicyTerms(terms([entry({ policy: { ...goodValues, extra: 1 } })]), placeOrder).ok).toBe(true);
  });

  it.each([
    ["the tool is not in the terms", terms([{ ...entry(), tool: "Other" }])],
    ["the tool is not enabled", terms([entry({ enable: false })])],
    ["enable is not a boolean", terms([entry({ enable: "yes" })])],
  ])("blocks TOOL_NOT_ENABLED when %s", (_n, t) => {
    expect(checkPolicyTerms(t, placeOrder)).toMatchObject({ ok: false, detail: "TOOL_NOT_ENABLED" });
  });

  it("blocks SETTING_MISSING when a setting has no value", () => {
    const { note: _n, ...rest } = goodValues;
    expect(checkPolicyTerms(terms([entry({ policy: rest })]), placeOrder)).toMatchObject({ ok: false, detail: "SETTING_MISSING" });
    expect(checkPolicyTerms(terms([entry({ policy: undefined })]), placeOrder)).toMatchObject({ ok: false, detail: "SETTING_MISSING" });
    expect(checkPolicyTerms(terms([entry({ policy: { ...goodValues, note: null } })]), placeOrder)).toMatchObject({ ok: false, detail: "SETTING_MISSING" });
  });

  it.each([
    ["number as text", { dailyMax: "500" }],
    ["boolean as text", { confirmEach: "true" }],
    ["pick one outside the options", { channel: "fax" }],
    ["pick one not text", { channel: 1 }],
    ["pick many outside the options", { markets: ["MY", "US"] }],
    ["pick many twice the same", { markets: ["MY", "MY"] }],
    ["pick many not a list", { markets: "MY" }],
    ["text as number", { note: 5 }],
    ["text list over its limit", { emails: ["a", "b", "c"] }],
    ["text list with a number", { emails: [1] }],
    ["date not a date", { startDate: "01/12/2026" }],
    ["date that does not exist", { startDate: "2026-02-30" }],
  ])("blocks SETTING_WRONG_TYPE for %s", (_n, bad) => {
    expect(checkPolicyTerms(terms([entry({ policy: { ...goodValues, ...bad } })]), placeOrder)).toMatchObject({
      ok: false,
      detail: "SETTING_WRONG_TYPE",
    });
  });

  it("blocks SETTING_WRONG_TYPE for a number too big to be finite", () => {
    const t = terms([entry()]).replace('"dailyMax":500', '"dailyMax":1e999');
    expect(checkPolicyTerms(t, placeOrder)).toMatchObject({ ok: false, detail: "SETTING_WRONG_TYPE" });
  });

  it.each([
    ["not JSON", "{"],
    ["not a list", JSON.stringify({ tool: "PlaceOrder" })],
    ["not text", 42],
    ["absent", undefined],
    ["a policy that is not an object", terms([entry({ policy: [1] })])],
  ])("blocks TERMS_UNREADABLE when the terms are %s", (_n, t) => {
    expect(checkPolicyTerms(t, placeOrder)).toMatchObject({ ok: false, detail: "TERMS_UNREADABLE" });
  });
});
