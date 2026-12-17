/**
 * x401 v2 service verifier (docs/08-wire-contract.md §7 to §13): the service side of the one AVG flow.
 *
 *  1. `handleCall` on every tool call. With no proof it looks the tool up on the service's agent card, asks AVG
 *     for a challenge of the tool's tier and answers `401` + `PROOF-REQUEST`. With a `PROOF-RESPONSE` it checks
 *     the proof token and lets the call through.
 *  2. `handleProof` on the proof endpoint: forwards the agent's answer to AVG, checks the signed verdict and, on
 *     ALLOW, issues a proof token (Tier 0 reusable for the agent; Tier 1 to 4 single use for this one call).
 *
 * Both return an HTTP answer for the service to send; neither throws an `X401V2Error`.
 */

import { randomBytes } from "node:crypto";
import { AvgClient } from "./avg-client.js";
import { defineServiceConfig, TIER_N_TOKEN_TTL_SEC, type ResolvedServiceConfig, type X401ServiceConfig } from "./config.js";
import { errorReply, X401V2Error, X401V2ErrorCode, type HttpReply } from "./errors.js";
import { decodeProofResponseV2, encodeProofRequestV2, readHeader } from "./headers.js";
import { checkPolicyTerms } from "./policy-check.js";
import { RegistryToolCatalog, type CatalogTool, type Tier } from "./registry-card.js";
import {
  InMemoryActionLedger,
  InMemoryChallengeStore,
  InMemoryTokenStore,
  type ActionLedger,
  type AgentInfo,
  type CallAmount,
  type ChallengeRecord,
  type ChallengeStore,
  type TokenRecord,
  type TokenStore,
} from "./stores.js";
import { VerdictVerifier, type VerdictPayload } from "./verdict.js";

export type { HttpReply } from "./errors.js";

export type RequestHeaders = Record<string, string | string[] | undefined>;

/** One tool call, as the service passes it in. */
export interface ToolCall {
  /** The tool name, as on the agent card. */
  tool: string;
  headers: RequestHeaders;
  /** Tier 3 and 4: what the call spends. Ignored on other tiers. */
  amount?: CallAmount;
  /** Tier 4: where the money goes. Ignored on other tiers. */
  destination?: string;
  /** Extra claims to ask AVG for. */
  claims?: string[];
  /** The service's own reference for the call, passed to AVG. */
  serviceReference?: string;
}

/** The call's amount and destination, checked and in canonical form (only for the tiers that use them). */
interface Checked {
  amount?: CallAmount;
  destination?: string;
}

export type CallResult = { allowed: true; agent: AgentInfo } | { allowed: false; reply: HttpReply };

/** What the service's own policy check gets (Tier 1 to 4, after the SDK checked the owner's terms). */
export interface PolicyContext {
  agentDid: string;
  ownerDid?: string;
  tool: string;
  tier: Tier;
  actionId: string;
  /** The owner's settings of this tool, checked against the card. */
  policy: Record<string, unknown>;
  amount?: CallAmount;
  destination?: string;
  serviceVersion?: string;
}

export type PolicyDecision = { ok: true } | { ok: false; message?: string };

/** One action-log entry. The service keeps these; the SDK keeps none. */
export interface ActionEvent extends AgentInfo {
  /** Epoch ms. */
  at: number;
}

export interface X401ServiceVerifierOptions {
  stores?: { challenges?: ChallengeStore; tokens?: TokenStore; actions?: ActionLedger };
  fetch?: typeof fetch;
  now?: () => number;
  /**
   * The service's own limits (for example a daily total from the owner's settings). Asked after AVG's ALLOW
   * on Tier 1 to 4, before a token is issued. `ok: false` answers POLICY_LIMIT_EXCEEDED.
   */
  checkPolicy?: (ctx: PolicyContext) => PolicyDecision | Promise<PolicyDecision>;
  /** Called once per call let through, to write the action log. A throwing hook never changes the answer. */
  onAction?: (event: ActionEvent) => void | Promise<void>;
  /**
   * Called when a call or proof is refused because of a problem on the service's side (Registry, AVG, its key,
   * a verdict that does not check out), with the detail the agent is not told. For the service's log. A
   * throwing hook never changes the answer.
   */
  onProblem?: (event: ProblemEvent) => void;
}

/** A refusal's detail for the service's own log. Never sent to the agent. */
export interface ProblemEvent {
  code: string;
  detail: string;
  challengeId?: string;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Used when AVG's challenge has no readable `expiresAt`. */
const DEFAULT_CHALLENGE_TTL_MS = 300_000;
/** A challenge is never kept longer than this, whatever `expiresAt` AVG gives. */
const MAX_CHALLENGE_TTL_MS = 3_600_000;
/** AVG's rules for a call amount (`/v1/challenge`): a decimal number as text, and a currency code. */
const AMOUNT_VALUE = /^\d{1,18}(\.\d{1,8})?$/;
const CURRENCY = /^[A-Z0-9]{2,10}$/;
const MAX_DESTINATION = 200;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v !== "";

const badCall = (why: string): never => {
  throw new X401V2Error(X401V2ErrorCode.INVALID_REQUEST, why);
};

/**
 * The call amount in its one canonical form: `{ valued: false }` or `{ value, currency }` (a `valued: true` member is
 * dropped). Anything else is refused, so a token is never matched against an amount that was not checked.
 */
function canonicalAmount(a: unknown): CallAmount | undefined {
  if (a === undefined) return undefined;
  if (!isRecord(a)) return badCall("The call amount is not an object");
  const keys = Object.keys(a);
  if (a.valued === false) {
    return keys.length === 1 ? { valued: false } : badCall("An unvalued amount has no other fields");
  }
  if (keys.some((k) => !["valued", "value", "currency"].includes(k)) || (a.valued !== undefined && a.valued !== true)) {
    return badCall("The call amount has unknown fields");
  }
  if (typeof a.value !== "string" || !AMOUNT_VALUE.test(a.value)) return badCall("The call amount value must be a decimal number as text");
  if (typeof a.currency !== "string" || !CURRENCY.test(a.currency)) return badCall("The call amount currency must be 2 to 10 capital letters or digits");
  return { value: a.value, currency: a.currency };
}

function checkedDestination(d: unknown): string | undefined {
  if (d === undefined) return undefined;
  if (typeof d !== "string" || d.trim() === "" || d.length > MAX_DESTINATION) return badCall(`The destination must be text of 1 to ${MAX_DESTINATION} characters`);
  return d;
}

const amountKey = (a: CallAmount | undefined): string => (a === undefined ? "" : JSON.stringify(a));

export class X401ServiceVerifier {
  private readonly cfg: ResolvedServiceConfig;
  private readonly now: () => number;
  private readonly catalog: RegistryToolCatalog;
  private readonly avg: AvgClient;
  private readonly verdicts: VerdictVerifier;
  private readonly challenges: ChallengeStore;
  private readonly tokens: TokenStore;
  private readonly actions: ActionLedger;
  private readonly checkPolicy?: X401ServiceVerifierOptions["checkPolicy"];
  private readonly onAction?: X401ServiceVerifierOptions["onAction"];
  private readonly onProblem?: X401ServiceVerifierOptions["onProblem"];

  constructor(cfg: X401ServiceConfig, opts: X401ServiceVerifierOptions = {}) {
    this.cfg = defineServiceConfig(cfg);
    this.now = opts.now ?? Date.now;
    const fetchFn = opts.fetch;
    this.catalog = new RegistryToolCatalog(
      { registryUrl: this.cfg.registryUrl, serviceDid: this.cfg.serviceDid, timeoutMs: this.cfg.registryTimeoutMs, cacheSec: this.cfg.registryCacheSec },
      { fetch: fetchFn, now: this.now },
    );
    this.avg = new AvgClient({ avgUrl: this.cfg.avgUrl, apiKey: this.cfg.avgApiKey, timeoutMs: this.cfg.avgTimeoutMs }, { fetch: fetchFn });
    this.verdicts = new VerdictVerifier(
      {
        avgUrl: this.cfg.avgUrl,
        issuer: this.cfg.avgIssuer,
        audience: this.cfg.audience,
        serviceDid: this.cfg.serviceDid,
        jwksCacheSec: this.cfg.jwksCacheSec,
        timeoutMs: this.cfg.avgTimeoutMs,
      },
      { fetch: fetchFn, now: this.now },
    );
    this.challenges = opts.stores?.challenges ?? new InMemoryChallengeStore(this.now);
    this.tokens = opts.stores?.tokens ?? new InMemoryTokenStore(this.now);
    this.actions = opts.stores?.actions ?? new InMemoryActionLedger(this.now);
    this.checkPolicy = opts.checkPolicy;
    this.onAction = opts.onAction;
    this.onProblem = opts.onProblem;
  }

  /** Handle a tool call: challenge it, or let it through on a valid proof token. */
  async handleCall(call: ToolCall): Promise<CallResult> {
    try {
      return await this.call(call);
    } catch (e) {
      if (e instanceof X401V2Error) return { allowed: false, reply: this.refuse(e) };
      throw e;
    }
  }

  /** Handle a POST to the proof endpoint (the parsed JSON body). */
  async handleProof(body: unknown): Promise<HttpReply> {
    try {
      return await this.proof(body);
    } catch (e) {
      if (e instanceof X401V2Error) return this.refuse(e);
      throw e;
    }
  }

  /** The reply for a refusal; its internal detail goes to `onProblem` only. */
  private refuse(e: X401V2Error): HttpReply {
    if (e.internal !== undefined && this.onProblem) {
      try {
        this.onProblem({ code: e.code, detail: e.internal, ...(e.extra.challengeId !== undefined ? { challengeId: e.extra.challengeId } : {}) });
      } catch {
        // the service's log; a failure there never changes the answer
      }
    }
    return errorReply(e);
  }

  // ---- tool call --------------------------------------------------------------------------------------------

  private async call(call: ToolCall): Promise<CallResult> {
    const header = readHeader(call.headers, this.cfg.actionIdHeader);
    if (header === undefined || !UUID.test(header)) {
      throw new X401V2Error(X401V2ErrorCode.ACTION_ID_MISSING, `Every call needs a UUID in the ${this.cfg.actionIdHeader} header`);
    }
    // UUIDs are case-insensitive (RFC 9562 writes them in lower case). One form, made here and not left to AVG, for
    // the challenge, the verdict check and every comparison.
    const actionId = header.toLowerCase();
    const found = await this.catalog.lookup(call.tool);
    if (found.kind !== "tool") {
      throw new X401V2Error(X401V2ErrorCode.TOOL_NOT_LISTED, `${call.tool} is not a tool of this service`);
    }
    const tool = found.tool;
    const checked: Checked = {
      amount: tool.tier >= 3 ? canonicalAmount(call.amount) : undefined,
      destination: tool.tier === 4 ? checkedDestination(call.destination) : undefined,
    };
    const proofResponse = readHeader(call.headers, this.cfg.proofResponseHeader);
    if (proofResponse !== undefined) return this.useToken(tool, actionId, checked, proofResponse);
    if (await this.actions.seen(actionId)) {
      throw new X401V2Error(X401V2ErrorCode.ACTION_ID_REUSED, "This action id has already run");
    }
    return { allowed: false, reply: await this.challenge(call, tool, actionId, checked) };
  }

  private async challenge(call: ToolCall, tool: CatalogTool, actionId: string, checked: Checked): Promise<HttpReply> {
    const tier = tool.tier;
    const { amount, destination } = checked;
    const request: Record<string, unknown> = {
      tier,
      ...(tier > 0 ? { actionId } : {}),
      ...(amount !== undefined ? { amount } : {}),
      ...(destination !== undefined ? { destination } : {}),
      ...(call.claims !== undefined ? { claims: call.claims } : {}),
      ...(call.serviceReference !== undefined ? { serviceReference: call.serviceReference } : {}),
    };
    const challenge = await this.avg.createChallenge(request);
    const challengeId = challenge.challengeId as string;
    const parsed = typeof challenge.expiresAt === "string" ? Date.parse(challenge.expiresAt) : NaN;
    const record: ChallengeRecord = {
      challengeId,
      challenge,
      tool: tool.tool,
      tier,
      actionId: tier > 0 ? actionId : null,
      ...(amount !== undefined ? { amount } : {}),
      ...(destination !== undefined ? { destination } : {}),
      expiresAt: Math.min(Number.isNaN(parsed) ? this.now() + DEFAULT_CHALLENGE_TTL_MS : parsed, this.now() + MAX_CHALLENGE_TTL_MS),
    };
    await this.challenges.put(record);
    const { header, body } = encodeProofRequestV2(challenge, this.cfg.proofEndpoint);
    return { status: 401, headers: { [this.cfg.proofRequestHeader]: header, "Cache-Control": "no-store" }, body };
  }

  private async useToken(tool: CatalogTool, actionId: string, checked: Checked, proofResponse: string): Promise<CallResult> {
    const { challengeId, proofToken } = decodeProofResponseV2(proofResponse);
    const invalid = (): never => {
      throw new X401V2Error(X401V2ErrorCode.PROOF_TOKEN_INVALID, "The proof token is not valid for this call");
    };
    const rec = await this.tokens.get(proofToken);
    if (!rec || rec.challengeId !== challengeId || rec.tier !== tool.tier) return invalid();
    if (tool.tier > 0) {
      const sameCall =
        rec.tool === tool.tool &&
        rec.actionId === actionId &&
        (tool.tier < 3 || amountKey(rec.amount) === amountKey(checked.amount)) &&
        (tool.tier < 4 || rec.destination === checked.destination);
      if (!sameCall) return invalid();
      // single use: whoever takes it first gets the call
      if (!(await this.tokens.take(proofToken))) return invalid();
    }
    if (!(await this.actions.claim(rec.agent.agentDid, actionId, this.cfg.actionRetentionSec * 1000))) {
      throw new X401V2Error(X401V2ErrorCode.ACTION_ID_REUSED, "This action id has already run");
    }
    const agent: AgentInfo = { ...rec.agent, tool: tool.tool, tier: tool.tier, actionId };
    await this.logAction(agent);
    return { allowed: true, agent };
  }

  private async logAction(agent: AgentInfo): Promise<void> {
    if (!this.onAction) return;
    try {
      await this.onAction({ ...agent, at: this.now() });
    } catch {
      // the action log is the service's; a failure there never changes the answer
    }
  }

  // ---- proof endpoint ---------------------------------------------------------------------------------------

  private async proof(body: unknown): Promise<HttpReply> {
    if (
      !isRecord(body) ||
      !nonEmpty(body.challengeId) ||
      !(isRecord(body.presentation) || nonEmpty(body.presentation)) ||
      !nonEmpty(body.proof) ||
      !nonEmpty(body.holderPublicKey)
    ) {
      const named = isRecord(body) && nonEmpty(body.challengeId) ? { challengeId: body.challengeId } : {};
      throw new X401V2Error(X401V2ErrorCode.INVALID_REQUEST, "The proof needs challengeId, presentation, proof and holderPublicKey", named);
    }
    const challengeId = body.challengeId;
    const rec = await this.challenges.get(challengeId);
    if (!rec) {
      throw new X401V2Error(X401V2ErrorCode.PROOF_REQUEST_NOT_FOUND, "This service has no open challenge with that id", { challengeId });
    }
    try {
      return await this.verifyWithAvg(rec, {
        challengeId,
        presentation: body.presentation,
        proof: body.proof,
        holderPublicKey: body.holderPublicKey,
      });
    } catch (e) {
      if (e instanceof X401V2Error && e.extra.challengeId === undefined) {
        throw new X401V2Error(e.code, e.message, { ...e.extra, challengeId }, { status: e.status, ...(e.internal !== undefined ? { internal: e.internal } : {}) });
      }
      throw e;
    }
  }

  private async verifyWithAvg(rec: ChallengeRecord, forward: Record<string, unknown>): Promise<HttpReply> {
    // Everything that can fail for a reason on this side is read BEFORE AVG uses up the challenge: AVG's keys and,
    // for Tier 1 to 4, the tool on the card. A failure here leaves the challenge open (503).
    await this.verdicts.ready();
    let tool: CatalogTool | undefined;
    if (rec.tier > 0) {
      const found = await this.catalog.lookup(rec.tool);
      if (found.kind !== "tool") throw new X401V2Error(X401V2ErrorCode.TOOL_NOT_LISTED, `${rec.tool} is no longer a tool of this service`);
      tool = found.tool;
    }
    const a = await this.avg.verify(forward);
    const code = isRecord(a.body) && typeof a.body.code === "string" ? a.body.code : "";
    const retry = a.retryAfterSec !== undefined ? { retryAfterSec: a.retryAfterSec } : {};
    if (a.status !== 200) {
      if (a.status === 400) {
        // The challenge stays open: the agent may try again (AVG closes it after five failures).
        if (code === X401V2ErrorCode.CHALLENGE_MISMATCH || code === X401V2ErrorCode.PROOF_INVALID) {
          throw new X401V2Error(code, "AVG did not accept the proof");
        }
        throw new X401V2Error(X401V2ErrorCode.INVALID_REQUEST, "AVG refused the proof request");
      }
      const closed: Record<number, X401V2ErrorCode> = {
        404: X401V2ErrorCode.PROOF_REQUEST_NOT_FOUND,
        410: X401V2ErrorCode.PROOF_REQUEST_EXPIRED,
        422: X401V2ErrorCode.PROOF_REQUEST_ALREADY_USED,
      };
      const closedCode = closed[a.status];
      if (closedCode !== undefined) {
        await this.challenges.delete(rec.challengeId);
        throw new X401V2Error(closedCode, "AVG has closed this challenge");
      }
      if (a.status === 503 && code === X401V2ErrorCode.VERIFIER_UNAVAILABLE) {
        throw new X401V2Error(X401V2ErrorCode.VERIFIER_UNAVAILABLE, "The verifier is busy; try again", retry);
      }
      throw new X401V2Error(X401V2ErrorCode.AVG_UNAVAILABLE, "AVG cannot check the proof now", retry, { internal: `AVG /v1/verify answered ${a.status}${code ? ` ${code}` : ""}` });
    }
    // AVG has decided: the challenge is used whatever happens next.
    await this.challenges.delete(rec.challengeId);
    if (!isRecord(a.body) || !nonEmpty(a.body.verdict)) {
      throw new X401V2Error(X401V2ErrorCode.VERDICT_INVALID, "The AVG verdict was refused", {}, { internal: "AVG /v1/verify returned 200 without a verdict" });
    }
    let v: VerdictPayload;
    try {
      v = await this.verdicts.verify(a.body.verdict, { challengeId: rec.challengeId, actionId: rec.actionId, tier: rec.tier });
    } catch (e) {
      // The challenge is used up now: a 503 ("try again, it stays open") would be wrong. The agent can call the tool
      // again with the same action id for a new challenge.
      if (e instanceof X401V2Error && e.code === X401V2ErrorCode.AVG_UNAVAILABLE) {
        throw new X401V2Error(X401V2ErrorCode.VERDICT_INVALID, "The AVG verdict could not be checked", {}, { internal: `${e.internal ?? e.message} (after AVG answered)` });
      }
      throw e;
    }
    if (v.decision === "DENY") {
      throw new X401V2Error(v.reason, `AVG denied the proof: ${v.reason}`, { ...(Array.isArray(v.missingClaims) ? { missingClaims: v.missingClaims } : {}) }, { status: 403 });
    }
    return this.issueToken(rec, v, tool);
  }

  private async issueToken(rec: ChallengeRecord, v: VerdictPayload, tool: CatalogTool | undefined): Promise<HttpReply> {
    const agent: AgentInfo = {
      agentDid: v.agentDid as string,
      ...(v.ownerDid !== undefined ? { ownerDid: v.ownerDid } : {}),
      ...(v.credentialLevel !== undefined ? { credentialLevel: v.credentialLevel } : {}),
      ...(v.idIssuer !== undefined ? { idIssuer: v.idIssuer } : {}),
      ...(v.claims !== undefined ? { claims: v.claims } : {}),
      tier: rec.tier,
      tool: rec.tool,
      actionId: rec.actionId ?? "",
      challengeId: rec.challengeId,
    };
    if (rec.tier > 0 && tool) {
      const terms = checkPolicyTerms(v.policyTerms, tool);
      if (!terms.ok) throw new X401V2Error(X401V2ErrorCode.POLICY_BLOCKED, terms.message, { detail: terms.detail });
      agent.policy = terms.values;
      if (v.serviceVersion !== undefined) agent.serviceVersion = v.serviceVersion;
      if (this.checkPolicy) {
        const decision = await this.checkPolicy({
          agentDid: agent.agentDid,
          ...(agent.ownerDid !== undefined ? { ownerDid: agent.ownerDid } : {}),
          tool: rec.tool,
          tier: rec.tier,
          actionId: agent.actionId,
          policy: terms.values,
          ...(rec.amount !== undefined ? { amount: rec.amount } : {}),
          ...(rec.destination !== undefined ? { destination: rec.destination } : {}),
          ...(v.serviceVersion !== undefined ? { serviceVersion: v.serviceVersion } : {}),
        });
        if (!decision.ok) {
          throw new X401V2Error(X401V2ErrorCode.POLICY_LIMIT_EXCEEDED, decision.message ?? "The service's policy does not allow this call");
        }
      }
    }
    const ttlSec = rec.tier === 0 ? this.cfg.tier0TokenTtlSec : TIER_N_TOKEN_TTL_SEC;
    const token = `pt_${randomBytes(32).toString("base64url")}`;
    const record: TokenRecord = {
      token,
      challengeId: rec.challengeId,
      tier: rec.tier,
      agent,
      ...(rec.tier > 0 ? { tool: rec.tool, actionId: agent.actionId } : {}),
      ...(rec.amount !== undefined ? { amount: rec.amount } : {}),
      ...(rec.destination !== undefined ? { destination: rec.destination } : {}),
      expiresAt: this.now() + ttlSec * 1000,
    };
    await this.tokens.put(record);
    return {
      status: 200,
      headers: { "Cache-Control": "no-store" },
      body: { x401Version: 2, challengeId: rec.challengeId, proofToken: token, expiresIn: ttlSec },
    };
  }
}
