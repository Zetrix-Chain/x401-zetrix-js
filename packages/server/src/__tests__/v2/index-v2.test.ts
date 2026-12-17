import { describe, expect, it } from "vitest";
import * as sdk from "../../index.js";

describe("package exports (dual mode)", () => {
  it("keeps the v1 verifier and adds the v2 service verifier next to it", () => {
    expect(typeof sdk.X401Verifier).toBe("function");
    expect(typeof sdk.X401ServiceVerifier).toBe("function");
    expect(typeof sdk.defineServiceConfig).toBe("function");
    expect(typeof sdk.requireServiceProof).toBe("function");
    expect(typeof sdk.serviceProofEndpoint).toBe("function");
    expect(typeof sdk.InMemoryChallengeStore).toBe("function");
    expect(typeof sdk.InMemoryTokenStore).toBe("function");
    expect(typeof sdk.InMemoryActionLedger).toBe("function");
    expect(sdk.X401V2ErrorCode.POLICY_BLOCKED).toBe("POLICY_BLOCKED");
    expect(sdk.DEFAULT_ACTION_ID_HEADER).toBe("X401-ACTION-ID");
    expect(typeof sdk.encodeProofRequestV2).toBe("function");
    expect(typeof sdk.decodeProofResponseV2).toBe("function");
  });
});
