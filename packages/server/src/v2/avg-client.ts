/**
 * The two AVG calls of the one flow: `POST /v1/challenge` and `POST /v1/verify` (AVG service API). Hosted AVG
 * gets the API key as a Bearer token; a Local AVG gets none.
 */

import { X401V2Error, X401V2ErrorCode } from "./errors.js";

export interface AvgClientConfig {
  avgUrl: string;
  apiKey?: string;
  timeoutMs: number;
}

export interface AvgAnswer {
  status: number;
  /** The JSON body, or undefined when it is not JSON. */
  body: unknown;
  retryAfterSec?: number;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function retryAfter(res: Response): number | undefined {
  const v = res.headers.get("retry-after");
  if (v === null || !/^\d{1,6}$/.test(v.trim())) return undefined;
  return Number(v.trim());
}

async function jsonOrUndefined(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    return undefined;
  }
}

export class AvgClient {
  private readonly cfg: AvgClientConfig;
  private readonly fetchFn: typeof fetch;

  constructor(cfg: AvgClientConfig, deps: { fetch?: typeof fetch } = {}) {
    this.cfg = cfg;
    this.fetchFn = deps.fetch ?? ((...a) => fetch(...a));
  }

  private async post(path: string, body: unknown): Promise<AvgAnswer> {
    let res: Response;
    try {
      res = await this.fetchFn(`${this.cfg.avgUrl}${path}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          ...(this.cfg.apiKey !== undefined ? { authorization: `Bearer ${this.cfg.apiKey}` } : {}),
        },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(this.cfg.timeoutMs),
      });
    } catch (e) {
      const why = e instanceof Error && e.name === "TimeoutError" ? "timed out" : "could not be reached";
      throw new X401V2Error(X401V2ErrorCode.AVG_UNAVAILABLE, "AVG cannot be reached now", {}, { internal: `AVG ${path}: ${why}` });
    }
    const ra = retryAfter(res);
    return { status: res.status, body: await jsonOrUndefined(res), ...(ra !== undefined ? { retryAfterSec: ra } : {}) };
  }

  /** Create a challenge. Returns it exactly as AVG did. */
  async createChallenge(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const a = await this.post("/v1/challenge", request);
    if (a.status === 429 || a.status === 503) {
      throw new X401V2Error(
        X401V2ErrorCode.AVG_UNAVAILABLE,
        "AVG cannot make a challenge now",
        { ...(a.retryAfterSec !== undefined ? { retryAfterSec: a.retryAfterSec } : {}) },
        { internal: `AVG /v1/challenge answered ${a.status}` },
      );
    }
    if (a.status !== 201) {
      const code = isRecord(a.body) && typeof a.body.code === "string" ? ` ${a.body.code}` : "";
      throw new X401V2Error(X401V2ErrorCode.CHALLENGE_CREATE_FAILED, "The challenge could not be made", {}, { internal: `AVG /v1/challenge answered ${a.status}${code}` });
    }
    if (!isRecord(a.body) || typeof a.body.challengeId !== "string" || a.body.challengeId === "") {
      throw new X401V2Error(X401V2ErrorCode.CHALLENGE_CREATE_FAILED, "The challenge could not be made", {}, { internal: "AVG /v1/challenge returned no challengeId" });
    }
    return a.body;
  }

  /** Send the agent's answer to AVG. The caller maps the answer. */
  verify(body: Record<string, unknown>): Promise<AvgAnswer> {
    return this.post("/v1/verify", body);
  }
}
