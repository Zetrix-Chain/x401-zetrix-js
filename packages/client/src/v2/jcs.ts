/**
 * RFC 8785 JSON Canonicalization Scheme, for what an x401 v2 challenge holds (contract §9.1): strings, whole numbers,
 * booleans, null, arrays and plain objects. Written here, not taken from a library, so the client keeps running on
 * Node 18 (the `canonicalize` package needs Node 20) and adds no dependency. Checked against the shared vectors.
 */
import { createHash } from "node:crypto";

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function str(s: string): string {
  if (LONE_SURROGATE.test(s)) throw new TypeError("JCS: a string holds a lone surrogate");
  // ECMAScript JSON string serialisation is the one RFC 8785 uses (3.2.2.2).
  return JSON.stringify(s);
}

function write(v: unknown): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "string":
      return str(v);
    case "number":
      if (!Number.isSafeInteger(v)) throw new TypeError("JCS: only whole numbers within 2^53 are allowed in a challenge");
      return String(v === 0 ? 0 : v); // -0 is written 0
    case "object": {
      if (Array.isArray(v)) return `[${v.map(write).join(",")}]`;
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new TypeError("JCS: only plain objects are allowed");
      const o = v as Record<string, unknown>;
      // Default sort compares UTF-16 code units, the order RFC 8785 3.2.3 asks for.
      const keys = Object.keys(o).sort();
      return `{${keys.map((k) => `${str(k)}:${write(o[k])}`).join(",")}}`;
    }
    default:
      throw new TypeError(`JCS: a ${typeof v} cannot be in a challenge`);
  }
}

/** The canonical JSON text of a value. Throws TypeError for anything a challenge cannot hold. */
export function jcs(value: unknown): string {
  return write(value);
}

/** lowercase hex( SHA-256( UTF-8( JCS( challenge ) ) ) ), contract §9.1. */
export function challengeHash(challenge: unknown): string {
  return createHash("sha256").update(Buffer.from(jcs(challenge), "utf8")).digest("hex");
}
