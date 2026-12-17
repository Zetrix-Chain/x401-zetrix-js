/**
 * The owner's PolicyVC terms in an ALLOW verdict (Tier 1 to 4), checked against the tool on the agent card
 * (contract §10.5). AVG passes the terms through without checking them, so the service SDK does:
 * the tool must be enabled, and every owner setting the card lists must have a value of the right type.
 *
 * `policyTerms` is the JSON text of the tier as the PolicyVC holds it: a list of `{ tool, endpoint, enable, policy }`.
 */

import type { PolicyBlockedDetail } from "./errors.js";
import type { CatalogTool, SettingSpec } from "./registry-card.js";

export type PolicyCheck =
  | { ok: true; values: Record<string, unknown> }
  | { ok: false; detail: PolicyBlockedDetail; message: string };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function isDate(v: unknown): boolean {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

function fits(s: SettingSpec, v: unknown): boolean {
  switch (s.kind) {
    case "number":
      return typeof v === "number" && Number.isFinite(v);
    case "boolean":
      return typeof v === "boolean";
    case "pickOne":
      return typeof v === "string" && (s.options as string[]).includes(v);
    case "pickMany":
      return Array.isArray(v) && new Set(v).size === v.length && v.every((x) => typeof x === "string" && (s.options as string[]).includes(x));
    case "text":
      return typeof v === "string";
    case "textList":
      return Array.isArray(v) && v.every((x) => typeof x === "string") && (s.maxItems === undefined || v.length <= s.maxItems);
    case "date":
      return isDate(v);
  }
}

export function checkPolicyTerms(policyTerms: unknown, tool: CatalogTool): PolicyCheck {
  const unreadable = (why: string): PolicyCheck => ({ ok: false, detail: "TERMS_UNREADABLE", message: `The owner's PolicyVC terms cannot be read: ${why}` });
  if (typeof policyTerms !== "string") return unreadable("the verdict carries none");
  let list: unknown;
  try {
    list = JSON.parse(policyTerms);
  } catch {
    return unreadable("they are not JSON");
  }
  if (!Array.isArray(list)) return unreadable("they are not a list");
  const entry = list.find((t) => isRecord(t) && t.tool === tool.tool) as Record<string, unknown> | undefined;
  if (!entry || entry.enable !== true) {
    return { ok: false, detail: "TOOL_NOT_ENABLED", message: `The owner has not enabled ${tool.tool} for this agent` };
  }
  if (entry.policy !== undefined && entry.policy !== null && !isRecord(entry.policy)) return unreadable(`the settings of ${tool.tool} are not an object`);
  const policy = (entry.policy ?? {}) as Record<string, unknown>;
  const values: Record<string, unknown> = {};
  for (const s of tool.settings) {
    const v = policy[s.key];
    if (v === undefined || v === null) {
      return { ok: false, detail: "SETTING_MISSING", message: `The owner setting ${s.key} of ${tool.tool} has no value` };
    }
    if (!fits(s, v)) {
      return { ok: false, detail: "SETTING_WRONG_TYPE", message: `The owner setting ${s.key} of ${tool.tool} is not a ${s.kind}` };
    }
    values[s.key] = v;
  }
  return { ok: true, values };
}
