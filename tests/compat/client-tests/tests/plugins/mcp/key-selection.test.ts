import { Buffer } from "node:buffer";

import { exportJWK, generateKeyPair, type JWTPayload, SignJWT } from "jose";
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

compatScenario(
  "MCP JWT options preserve claim presence, media types, and NumericDate validation order",
  async (ctx) => {
    const now = 1_800_000_000;
    const issuer = "https://issuer.fixture.test/mcp";
    const audience = "https://mcp.fixture.test/mcp/";
    const invalid = "invalid access token";
    const expired = "token expired";
    const noPayload = "no token payload";
    const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
    const key = { ...(await exportJWK(publicKey)), kid: "fixture" };
    const claims: JWTPayload = {
      iss: issuer,
      aud: audience,
      sub: "member",
      azp: "fixture-client",
      present: null,
      iat: now - 10,
      exp: now + 60,
    };
    const cases: {
      mode: string;
      expected: string | null;
      patch?: Record<string, unknown>;
      policy?: string;
      typ?: string | null;
      rawHeader?: Record<string, unknown>;
      critical?: string[];
    }[] = [
      { mode: "valid-null-required-claim", expected: null },
      { mode: "missing-required-claim", patch: { present: undefined }, expected: invalid },
      {
        mode: "missing-required-iat-before-expiry",
        patch: { iat: undefined, exp: now - 60 },
        expected: invalid,
      },
      { mode: "iat-type", patch: { iat: "1800000000" }, expected: invalid },
      { mode: "wrong-subject", patch: { sub: "other-member" }, expected: invalid },
      { mode: "wrong-issuer", patch: { iss: "https://other.fixture.test" }, expected: invalid },
      { mode: "wrong-audience", patch: { aud: "https://other.fixture.test" }, expected: invalid },
      {
        mode: "audience-list",
        patch: { aud: ["https://other.fixture.test", audience] },
        expected: null,
      },
      { mode: "absent-type", typ: null, expected: invalid },
      { mode: "qualified-type", typ: "Application/AT+JWT", expected: null },
      { mode: "media-type", policy: "media-type", typ: "EXAMPLE/A", expected: null },
      {
        mode: "media-type-with-extra-prefix",
        policy: "media-type",
        typ: "application/example/a",
        expected: invalid,
      },
      {
        mode: "future-iat-without-maximum-age",
        policy: "without-age",
        patch: { iat: now + 100 },
        expected: null,
      },
      { mode: "nonfinite-tolerance", policy: "nonfinite-tolerance", expected: noPayload },
      {
        mode: "tolerance-option-before-expiry",
        policy: "nonfinite-tolerance",
        patch: { exp: now - 60 },
        expected: noPayload,
      },
      { mode: "nonfinite-age", policy: "nonfinite-age", expected: noPayload },
      {
        mode: "expiry-before-maximum-age-option",
        policy: "nonfinite-age",
        patch: { exp: now - 60 },
        expected: expired,
      },
      { mode: "algorithm-disallowed", policy: "deny-algorithm", expected: invalid },
      {
        mode: "configured-critical-header",
        rawHeader: { crit: ["fixture"], fixture: false },
        critical: ["fixture"],
        expected: null,
      },
      {
        mode: "unknown-critical-header",
        rawHeader: { crit: ["fixture"], fixture: false },
        expected: invalid,
      },
      {
        mode: "missing-critical-header",
        rawHeader: { crit: ["fixture"] },
        critical: ["fixture"],
        expected: noPayload,
      },
      {
        mode: "empty-critical-header-list",
        rawHeader: { crit: [] },
        expected: noPayload,
      },
      {
        mode: "nonstring-critical-header-name",
        rawHeader: { crit: [1] },
        expected: noPayload,
      },
      {
        mode: "unencoded-jwt",
        rawHeader: { crit: ["b64"], b64: false },
        expected: invalid,
      },
      {
        mode: "negative-tolerance-at-iat-boundary",
        policy: "negative-tolerance",
        patch: { iat: now - 2 },
        expected: null,
      },
      {
        mode: "negative-tolerance-after-iat-boundary",
        policy: "negative-tolerance",
        patch: { iat: now - 1.99 },
        expected: invalid,
      },
      {
        mode: "negative-tolerance-at-expiry",
        policy: "negative-tolerance",
        patch: { exp: now + 2 },
        expected: expired,
      },
    ];
    for (const iat of [-65.25, -65, -64.75, 4.75, 5, 5.25]) {
      for (const nbf of [undefined, 4.75, 5, 5.25]) {
        for (const exp of [-5.25, -5, -4.75, 60]) {
          let expected: string | null = null;
          if (nbf !== undefined && nbf > 5) expected = invalid;
          else if (exp <= -5 || iat < -65) expected = expired;
          else if (iat > 5) expected = invalid;
          cases.push({
            mode: `clock-${iat}-${nbf ?? "absent"}-${exp}`,
            patch: {
              iat: now + iat,
              nbf: nbf === undefined ? undefined : now + nbf,
              exp: now + exp,
            },
            expected,
          });
        }
      }
    }
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = await Promise.all(
      cases.map(
        async ({ mode, policy = "standard", patch, typ = "at+jwt", rawHeader, critical }) => {
          const header = { alg: "EdDSA", kid: "fixture", ...(typ === null ? {} : { typ }) };
          const payload = { ...claims, ...patch };
          let token;
          if (rawHeader) {
            // Keep the genuine fixture signature when testing invalid JOSE header shapes.
            const signed = `${encode({ ...header, ...rawHeader })}.${encode(payload)}`;
            const signature = await crypto.subtle.sign(
              "Ed25519",
              privateKey,
              new TextEncoder().encode(signed),
            );
            token = `${signed}.${Buffer.from(signature).toString("base64url")}`;
          } else {
            token = await new SignJWT(payload).setProtectedHeader(header).sign(privateKey);
          }
          return { mode, policy, token, key, critical };
        },
      ),
    );
    return assertExactJsonModel(
      cases.map(({ mode, expected }) => ({
        mode,
        status: expected ? 401 : 204,
        invalid: expected !== null,
        message: expected,
      })),
      async () => {
        const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/mcp-jwt-options`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(input),
        });
        expect(response.status).toBe(200);
        return response;
      },
    );
  },
);
