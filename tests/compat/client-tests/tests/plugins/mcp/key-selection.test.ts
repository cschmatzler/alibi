import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "MCP requires one eligible JWKS key and ignores malformed key operation arrays",
  async (ctx) => {
    return assertExactJsonModel(
      [
        { mode: "single", status: 204, invalid: false, message: null },
        { mode: "ambiguous", status: 500, invalid: false, message: null },
        { mode: "duplicateOperations", status: 204, invalid: false, message: null },
        { mode: "malformedOperations", status: 204, invalid: false, message: null },
        { mode: "missingVerify", status: 401, invalid: true, message: "invalid access token" },
      ],
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/mcp-key-selection`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);

compatScenario(
  "MCP distinguishes absent, empty, and nonstring protected key identifiers",
  async (ctx) => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
    const publicJwk = await exportJWK(publicKey);
    const cases = [
      ["missing", undefined, "fixture", 204],
      ["matching", "fixture", "fixture", 204],
      ["empty", "", "fixture", 401],
      ["emptyMatches", "", "", 204],
      ["numeric", 7, "fixture", 401],
      ["null", null, "fixture", 401],
      ["false", false, "fixture", 401],
    ] as const;
    const input = await Promise.all(
      cases.map(async ([mode, kid, keyId]) => ({
        mode,
        token: await new SignJWT({ azp: "fixture-client", sub: "member" })
          .setProtectedHeader({
            alg: "EdDSA",
            ...(kid === undefined ? {} : { kid: kid as string }),
          })
          .setIssuer("https://issuer.fixture.test/mcp")
          .setAudience("https://mcp.fixture.test/mcp/")
          .setExpirationTime("5m")
          .sign(privateKey),
        key: { ...publicJwk, kid: keyId },
      })),
    );
    return assertExactJsonModel(
      cases.map(([mode, , , status]) => ({
        mode,
        status,
        invalid: status === 401,
        message: status === 401 ? "invalid access token" : null,
      })),
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/mcp-key-selection`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(input),
          });
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);

compatScenario(
  "MCP distinguishes unsupported key usage from key import type errors",
  async (ctx) => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
    const key = { ...(await exportJWK(publicKey)), kid: "fixture" };
    const token = await new SignJWT({ azp: "fixture-client", sub: "member" })
      .setProtectedHeader({ alg: "EdDSA", kid: "fixture" })
      .setIssuer("https://issuer.fixture.test/mcp")
      .setAudience("https://mcp.fixture.test/mcp/")
      .setExpirationTime("5m")
      .sign(privateKey);
    const cases = [
      ["supported", ["verify"], 204, null],
      ["unsupportedUsage", ["verify", "sign"], 500, null],
      ["unknownOperation", ["verify", "unknown"], 401, "no token payload"],
      ["duplicate", ["verify", "verify"], 401, "invalid access token"],
    ] as const;
    return assertExactJsonModel(
      cases.map(([mode, , status, message]) => ({
        mode,
        status,
        invalid: status === 401,
        message,
      })),
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/mcp-key-selection`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(
              cases.map(([mode, operations]) => ({
                mode,
                token,
                key: { ...key, key_ops: operations },
              })),
            ),
          });
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);

compatScenario("MCP retries expired JWKS and bounds its stale-key fallback", async (ctx) => {
  return assertExactJsonModel(
    [
      { phase: "warm", status: 204, fetches: 1 },
      { phase: "fresh", status: 204, fetches: 1 },
      { phase: "firstExpired", status: 204, fetches: 2 },
      { phase: "cooldown", status: 204, fetches: 2 },
      { phase: "unknownDuringCooldown", status: 503, fetches: 2 },
      { phase: "beforeRetry", status: 204, fetches: 2 },
      { phase: "recover", status: 204, fetches: 3 },
      { phase: "maximumStale", status: 503, fetches: 4 },
    ],
    async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/mcp-cache-aging`);
      expect(response.status).toBe(200);
      return response;
    },
  );
});
