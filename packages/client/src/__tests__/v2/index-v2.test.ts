/** The v2 public API, the PROOF-RESPONSE vector, and answer() for a v1 PROOF-REQUEST. */
import { describe, expect, it, vi } from "vitest";
import * as api from "../../index.js";
import { encodeProofResponseV2 } from "../../v2/proof-response.js";
import { V, b64u, walletSigner } from "./helpers.js";

describe("x401 client v2 public API", () => {
  it("exports the v2 pieces", () => {
    for (const name of ["challengeHash", "jcs", "holderDidOf", "holderPublicKeyOf", "parseProofRequestV2", "proofRequestVersion", "encodeProofResponseV2", "checkBeforeAnswer", "buildProof", "newActionId"]) {
      expect(typeof (api as Record<string, unknown>)[name], name).toBe("function");
    }
    expect(api.DEFAULT_ACTION_ID_HEADER).toBe("X401-ACTION-ID");
    expect(api.DEFAULT_PROOF_POST_TIMEOUT_MS).toBe(15000);
    expect(api.X401WalletErrorCode.PROOF_DENIED).toBe("PROOF_DENIED");
  });

  it("encodeProofResponseV2 gives the vector header value", () => {
    const j = JSON.parse(V.proofResponse.json) as { challengeId: string; proofToken: string };
    expect(encodeProofResponseV2(j.challengeId, j.proofToken)).toBe(V.proofResponse.headerValue);
  });

  it("answer(): a v1 PROOF-REQUEST goes to respondToChallenge under oid4vp and auto", async () => {
    for (const flow of ["oid4vp", "auto"] as const) {
      const wallet = new api.X401Wallet({ flow, oid4vpBaseUrl: "https://o.test/api" }, { signer: walletSigner(), vc: { createVp: vi.fn() } } as never);
      const v1 = vi.spyOn(wallet, "respondToChallenge").mockResolvedValue({ header: "h" } as never);
      const header = b64u(JSON.stringify({ request_id: "r" }));
      const out = await wallet.answer(header, { holderDid: "did:zid:h", serviceDid: "did:zid:s", verifiedEndpoints: [] });
      expect(out).toEqual({ version: 1, response: { header: "h" } });
      expect(v1).toHaveBeenCalledWith(header, "did:zid:h");
    }
  });
});
