/**
 * Express adapters for the x401 v2 service verifier. `express` is an optional peer dependency, so only
 * structural types are used here.
 *
 *   app.post("/x401/proof", express.json(), serviceProofEndpoint(verifier));
 *   app.post("/v1/orders", express.json(), requireServiceProof(verifier, {
 *     tool: "PlaceOrder",
 *     amount: (req) => ({ value: String(req.body.total), currency: "MYR" }),   // a decimal number as text
 *   }), handler);   // handler reads req.x401Agent
 */

import type { HttpReply } from "./errors.js";
import type { ToolCall, X401ServiceVerifier } from "./service-verifier.js";
import type { CallAmount } from "./stores.js";

export interface ExpressRequestLike {
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  [key: string]: unknown;
}

interface ExpressResponseLike {
  status(code: number): ExpressResponseLike;
  set(field: string, value: string): ExpressResponseLike;
  json(body: unknown): ExpressResponseLike;
}

type NextFunctionLike = (err?: unknown) => void;

export type ServiceRequestHandler = (req: ExpressRequestLike, res: ExpressResponseLike, next: NextFunctionLike) => void;

export interface RequireServiceProofOptions {
  /** The tool name on the agent card, or a function that reads it from the request. */
  tool: string | ((req: ExpressRequestLike) => string);
  /** Tier 3 and 4: what the call spends. */
  amount?: (req: ExpressRequestLike) => CallAmount | undefined;
  /** Tier 4: where the money goes. */
  destination?: (req: ExpressRequestLike) => string | undefined;
  claims?: string[];
  serviceReference?: (req: ExpressRequestLike) => string | undefined;
}

function send(res: ExpressResponseLike, reply: HttpReply): void {
  for (const [k, v] of Object.entries(reply.headers)) res.set(k, v);
  res.status(reply.status).json(reply.body);
}

/** Gate a tool route. On success the agent is on `req.x401Agent`. */
export function requireServiceProof(verifier: X401ServiceVerifier, opts: RequireServiceProofOptions): ServiceRequestHandler {
  return (req, res, next) => {
    const run = async () => {
      const amount = opts.amount?.(req);
      const destination = opts.destination?.(req);
      const serviceReference = opts.serviceReference?.(req);
      const call: ToolCall = {
        tool: typeof opts.tool === "function" ? opts.tool(req) : opts.tool,
        headers: req.headers,
        ...(amount !== undefined ? { amount } : {}),
        ...(destination !== undefined ? { destination } : {}),
        ...(opts.claims !== undefined ? { claims: opts.claims } : {}),
        ...(serviceReference !== undefined ? { serviceReference } : {}),
      };
      const r = await verifier.handleCall(call);
      if (r.allowed) {
        req.x401Agent = r.agent;
        next();
      } else {
        send(res, r.reply);
      }
    };
    run().catch(next);
  };
}

/** The proof endpoint. Needs a JSON body parser in front of it. */
export function serviceProofEndpoint(verifier: X401ServiceVerifier): ServiceRequestHandler {
  return (req, res, next) => {
    verifier
      .handleProof(req.body)
      .then((reply) => send(res, reply))
      .catch(next);
  };
}
