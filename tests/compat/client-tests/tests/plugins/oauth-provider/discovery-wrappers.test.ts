import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const control = "/__test/server-api/oauth-provider-discovery";
const initialization = await selectedPinnedTests(
  "packages/oauth-provider/src/oauth.test.ts",
  "8e27d6d2871546f6d48e5e80dd2b7c4c17a650112f10f956e4a19e0261f0924e",
  ["oauth - init"],
  [
    "should fail without the jwt plugin",
    "should pass with correct plugins",
    "should fail with secondaryStorage when session config is omitted",
    "should fail with secondaryStorage when storeSessionInDatabase is false",
    "should pass with secondaryStorage when storeSessionInDatabase is true",
    "should pass with dynamic baseURL config when ctx.baseURL is unresolved during init",
    "should still fail for an invalid configured jwt issuer",
  ],
);
const wrappers = await selectedPinnedTests(
  "packages/oauth-provider/src/metadata.test.ts",
  "e9eeb4a9b89a5ff3b655ef9a51a34fbe411325a9b5e2736754a659bbc662cb81",
  ["dynamic baseURL metadata wrappers"],
  [
    "oauthProviderAuthServerMetadata resolves baseURL from the incoming request",
    "oauthProviderOpenIdConfigMetadata resolves baseURL from the incoming request",
  ],
);

const mockJwt = (options?: unknown) => ({ kind: "jwt", options });
const mockOAuth = (options?: unknown) => ({ kind: "oauth", options });
const oauth = (options: object = {}) =>
  mockOAuth({ loginPage: "/login", consentPage: "/consent", ...options });

for (const test of initialization) {
  compatScenario(test.name, async (ctx) => {
    await test.run({
      expect,
      jwt: mockJwt,
      oauthProvider: mockOAuth,
      createSecondaryStorage: () => true,
      async getTestInstance(startup: unknown) {
        const response = await ctx.rawRequest({ path: control, method: "POST", json: { startup } });
        expect(response.status).toBe(200);
        const result = response.body as { ready: boolean; error?: string };
        if (!result.ready) throw new Error(result.error);
      },
    });
    return test.name;
  });
}

for (const test of wrappers) {
  compatScenario(test.name, async (ctx) => {
    const host = "tenant.example.com";
    const wrapper = (kind: string) => () => async (request: Request) =>
      ctx.actor().fetch(ctx.baseURL + control, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind, url: request.url, method: request.method }),
      });
    await test.run({
      expect,
      auth: null,
      host,
      expectedBaseURL: `https://${host}/api/auth`,
      oauthProviderAuthServerMetadata: wrapper("oauth"),
      oauthProviderOpenIdConfigMetadata: wrapper("openid"),
    });
    return test.name;
  });
}

compatScenario(
  "OAuth Provider startup validates both plugin orders and rotation stores",
  async (ctx) => {
    const rotation = oauth({ allowClientKeyRotation: true });
    const invalidIssuer = mockJwt({ jwt: { issuer: "not-an-absolute-url" } });
    const options = [
      { plugins: [oauth(), mockJwt()], expected: { ready: true } },
      { plugins: [oauth(), invalidIssuer], expected: { ready: false, error: "Invalid URL" } },
      { plugins: [oauth({ disableJwtPlugin: true })], expected: { ready: true } },
      { plugins: [invalidIssuer, oauth({ disableJwtPlugin: true })], expected: { ready: true } },
      {
        storage: "memory",
        plugins: [mockJwt(), rotation],
        expected: {
          ready: false,
          error:
            "`allowClientKeyRotation` requires single-use client assertions, which the memory adapter does not enforce",
        },
      },
      {
        storage: "serial",
        plugins: [mockJwt(), rotation],
        expected: {
          ready: false,
          error:
            '`allowClientKeyRotation` requires single-use client assertions, which `advanced.database.generateId: "serial"` does not enforce',
        },
      },
    ];
    const result = [];
    for (const { expected, ...startup } of options) {
      const response = await ctx.rawRequest({
        path: control,
        method: "POST",
        json: { startup },
        expectedJson:
          expected.error === undefined
            ? { ready: expected.ready }
            : { ready: expected.ready, error: expected.error },
      });
      expect(response.status).toBe(200);
      result.push(response.body);
    }
    return result;
  },
);

compatScenario(
  "Discovery wrappers preserve custom cache headers and use the incoming authority",
  async (ctx) => {
    const results = [];
    for (const [kind, host, headers, cacheControl] of [
      [
        "oauth",
        "tenant.example.com",
        [
          ["Content-Type", "text/plain"],
          ["x-metadata", "kept"],
        ],
        "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400",
      ],
      [
        "openid",
        "tenant-2.example.com",
        [
          ["Cache-Control", "no-store"],
          ["x-metadata", "kept"],
        ],
        "no-store",
      ],
      [
        "oauth",
        "tenant-2.example.com",
        [
          ["cache-control", ""],
          ["x-metadata", "kept"],
        ],
        "",
      ],
    ] as const) {
      const response = await ctx.actor().fetch(ctx.baseURL + control, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind,
          url: `https://${host}/application-metadata`,
          method: "POST",
          headers,
        }),
      });
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/json");
      expect(response.headers.get("cache-control")).toBe(cacheControl);
      expect(response.headers.get("x-metadata")).toBe("kept");
      const body = await response.json();
      expect(body.issuer).toBe(`https://${host}/api/auth`);
      expect(body.token_endpoint).toBe(`https://${host}/api/auth/oauth2/token`);
      results.push(body);
    }
    return results;
  },
);
