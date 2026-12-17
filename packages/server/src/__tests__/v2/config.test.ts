import { describe, expect, it } from "vitest";
import {
  defineServiceConfig,
  DEFAULT_ACTION_ID_HEADER,
  DEFAULT_TIER0_TOKEN_TTL_SEC,
} from "../../v2/config.js";
import { baseConfig } from "./helpers.js";

describe("defineServiceConfig", () => {
  it("applies the defaults", () => {
    const c = defineServiceConfig(baseConfig);
    expect(c.avgIssuer).toBe("https://avg.example.test");
    expect(c.tier0TokenTtlSec).toBe(DEFAULT_TIER0_TOKEN_TTL_SEC);
    expect(DEFAULT_TIER0_TOKEN_TTL_SEC).toBe(900);
    expect(c.actionIdHeader).toBe(DEFAULT_ACTION_ID_HEADER);
    expect(DEFAULT_ACTION_ID_HEADER).toBe("X401-ACTION-ID");
    expect(c.proofRequestHeader).toBe("PROOF-REQUEST");
    expect(c.proofResponseHeader).toBe("PROOF-RESPONSE");
    expect(c.registryCacheSec).toBe(60);
    expect(c.registryTimeoutMs).toBe(5000);
    expect(c.avgTimeoutMs).toBe(10000);
    expect(c.jwksCacheSec).toBe(300);
    expect(c.actionRetentionSec).toBe(86400);
  });

  it("strips trailing slashes from the base URLs", () => {
    const c = defineServiceConfig({ ...baseConfig, avgUrl: "https://avg.example.test/", registryUrl: "https://registry.example.test//" });
    expect(c.avgUrl).toBe("https://avg.example.test");
    expect(c.registryUrl).toBe("https://registry.example.test");
  });

  it("keeps an explicit issuer and accepts a Local AVG without an API key", () => {
    const { avgApiKey: _drop, ...local } = baseConfig;
    const c = defineServiceConfig({ ...local, avgUrl: "http://127.0.0.1:8080", avgIssuer: "https://avg.public.test" });
    expect(c.avgApiKey).toBeUndefined();
    expect(c.avgIssuer).toBe("https://avg.public.test");
  });

  it.each([
    ["avgUrl", { avgUrl: "ftp://avg.example.test" }],
    ["avgUrl http on a public host", { avgUrl: "http://avg.example.test" }],
    ["registryUrl", { registryUrl: "not a url" }],
    ["proofEndpoint http", { proofEndpoint: "http://api.example-service.test/x401/proof" }],
    ["serviceDid", { serviceDid: "did:zid:XYZ" }],
    ["audience", { audience: "  " }],
    ["avgApiKey blank", { avgApiKey: " " }],
    ["tier0TokenTtlSec low", { tier0TokenTtlSec: 299 }],
    ["tier0TokenTtlSec high", { tier0TokenTtlSec: 1801 }],
    ["tier0TokenTtlSec fraction", { tier0TokenTtlSec: 900.5 }],
    ["registryCacheSec", { registryCacheSec: 3601 }],
    ["avgTimeoutMs", { avgTimeoutMs: 0 }],
    ["actionIdHeader", { actionIdHeader: "" }],
  ])("refuses a bad %s", (_name, over) => {
    expect(() => defineServiceConfig({ ...baseConfig, ...over } as never)).toThrow(/x401 service config/);
  });
});
