import { DatabaseSync } from "node:sqlite";

import type { BetterAuthOptions } from "better-auth";
import { expect, vi } from "vitest";

import { publishedBaseUrlUtilities } from "../../../../reference-server/fixtures/base-url-utilities";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/better-auth/src/context/create-context.test.ts";
const digest = "ab989b8691952baaf36468a387164b8e591066eb604ae61e9c15aa3fbdf180ca";
const groups = [
  {
    name: "base URL and mount path",
    suite: ["base context creation"],
    titles: [
      "should respect base path",
      "should work with custom path",
      "handles empty basePath",
      "handles root basePath",
      "normalizes trailing slashes with default path",
    ],
  },
  {
    name: "session defaults and renewal",
    suite: ["base context creation", "session configuration"],
    titles: [
      "should use default session values",
      "should allow freshAge = 0",
      "should return false for cookieRefreshCache when undefined",
      "should set a value for cookieRefreshCache when database isn't provided",
      "should return false for cookieRefreshCache when explicitly false",
      "should calculate updateAge as 20% of maxAge when refreshCache is true",
      "should use default maxAge (7 days) for 20% calculation in stateless mode",
      "should use custom updateAge in cookieRefreshCache",
      "should allow custom session timeouts",
    ],
  },
  {
    name: "origin and CSRF policy",
    suite: ["base context creation", "security checks"],
    titles: [
      "should respect explicit disableOriginCheck setting",
      "should respect disableCSRFCheck setting",
      "should not skip CSRF check by default",
    ],
  },
  {
    name: "static trusted origins",
    suite: ["base context creation", "trusted origins"],
    titles: ["should include baseURL in trusted origins", "should include custom trusted origins"],
  },
  {
    name: "empty trusted origin entries",
    suite: ["base context creation", "trusted origins - environment variables"],
    titles: ["should filter out empty origin from trusted origin"],
  },
  {
    name: "startup account-linking providers",
    suite: ["base context creation", "trusted providers"],
    titles: [
      "should include static trusted providers",
      "should resolve dynamic trusted providers from function",
      "should return empty array when no trusted providers configured",
    ],
  },
  {
    name: "OAuth state and account cookies",
    suite: ["base context creation", "oauth configuration"],
    titles: [
      "should use cookie strategy as default storeStateStrategy if database is not provided",
      "should allow cookie storeStateStrategy",
      "should respect skipStateCookieCheck setting",
      "should default storeStateStrategy to 'database' when only secondaryStorage is configured",
      "should keep storeAccountCookie enabled when only secondaryStorage is configured",
    ],
  },
  {
    name: "application name",
    suite: ["base context creation", "app name"],
    titles: ["should use default app name", "should allow custom app name"],
  },
] as const;

async function initialize(ctx: ScenarioContext, probes: readonly unknown[]) {
  const result = await ctx.rawRequest({
    method: "POST",
    path: "/api/auth/__test/context-defaults",
    json: probes,
  });
  expect(result.status).toBe(200);
  expect(result.body).toBeInstanceOf(Array);
  expect(result.body).toHaveLength(probes.length);
  return result.body as unknown[];
}

for (const { name, suite, titles } of groups) {
  const cases = await selectedPinnedTests(path, digest, suite, titles);
  compatScenario(`pinned context assertions cover ${name}`, async (ctx) => {
    async function initBase({ database, secondaryStorage, ...options }: BetterAuthOptions = {}) {
      try {
        const trustedProviders = options.account?.accountLinking?.trustedProviders;
        const resolvedTrustedProviders =
          typeof trustedProviders === "function" ? await trustedProviders(undefined) : undefined;
        const [result] = await initialize(ctx, [
          {
            ...options,
            resolvedTrustedProviders,
            database: database !== undefined,
            secondaryStorage: secondaryStorage !== undefined,
          },
        ]);
        return result;
      } finally {
        if (database instanceof DatabaseSync) database.close();
      }
    }
    await replayPinnedTests(cases, { initBase, DatabaseSync, vi, expect });
  });
}

compatScenario(
  "startup config matches session and application option combinations",
  async (ctx) => {
    const probes = [];
    for (const database of [false, true]) {
      for (const secondaryStorage of [false, true]) {
        for (const refreshCache of [undefined, false, true, { updateAge: 0 }, { updateAge: 500 }]) {
          for (const expiresIn of [undefined, 0, 60, 10_000]) {
            for (const maxAge of [undefined, 0, 12.5, 1000]) {
              for (const appName of [undefined, "", "Configured App"]) {
                probes.push({
                  database,
                  secondaryStorage,
                  appName,
                  session: { expiresIn, cookieCache: { maxAge, refreshCache } },
                });
              }
            }
          }
        }
      }
    }
    const results = await initialize(ctx, probes);
    for (const [index, probe] of probes.entries()) {
      expect(results[index]).toMatchObject({
        appName: probe.appName || "Better Auth",
        sessionConfig: { expiresIn: probe.session.expiresIn || 604_800 },
      });
    }
  },
  [],
  60_000,
);

compatScenario(
  "blank static base URL follows the original HTTP request and trusted proxy setting",
  async (ctx) => {
    const request = {
      url: "http://transport.example.test/api/auth/observed-origin",
      headers: {
        "x-forwarded-host": "service.example.test",
        "x-forwarded-proto": "https",
      },
    };
    const observations = await initialize(
      ctx,
      [false, true].map((trustedProxyHeaders) => ({
        baseURL: "",
        trustedOrigins: ["https://app.example.test"],
        advanced: { trustedProxyHeaders },
        request,
      })),
    );
    expect(observations).toMatchObject([
      {
        baseURL: "",
        cookieSecure: true,
        cookieName: "__Secure-better-auth.session_token",
        resolvedRequest: {
          baseURL: "http://transport.example.test/api/auth",
          cookieName: "__Secure-better-auth.session_token",
          transportTrusted: true,
          configuredTrusted: true,
        },
      },
      {
        baseURL: "",
        cookieSecure: true,
        cookieName: "__Secure-better-auth.session_token",
        resolvedRequest: {
          baseURL: "https://service.example.test/api/auth",
          cookieName: "__Secure-better-auth.session_token",
          transportTrusted: false,
          configuredTrusted: true,
        },
      },
    ]);
  },
);

compatScenario(
  "startup preserves trusted provider labels and removes only empty entries",
  async (ctx) => {
    const values = ["", "google", "github", "apple", " GOOGLE ", "🙂", "", "github", "例"];
    const lists = Array.from({ length: 1 << values.length }, (_, mask) =>
      values.filter((_, index) => (mask & (1 << index)) !== 0),
    );
    const probes = lists.flatMap((trustedProviders) => [
      { account: { accountLinking: { trustedProviders } } },
      { resolvedTrustedProviders: trustedProviders },
    ]);
    const expected = lists.flatMap((values) => {
      const providers = values.filter((provider) => provider !== "");
      return [providers, providers];
    });
    const results = await initialize(ctx, probes);
    expect(
      results.map((result) => (result as { trustedProviders: string[] }).trustedProviders),
    ).toEqual(expected);
  },
  [],
  60_000,
);

compatScenario(
  "cross-subdomain cookies require a domain when the static base URL is blank",
  async (ctx) => {
    const results = await initialize(ctx, [
      {
        baseURL: "",
        reportBaseUrlError: true,
        advanced: { crossSubDomainCookies: { enabled: true } },
      },
      {
        baseURL: "",
        reportBaseUrlError: true,
        advanced: { crossSubDomainCookies: { enabled: true, domain: "example.test" } },
      },
    ]);
    expect(results).toEqual([
      { error: "baseURL is required when crossSubdomainCookies are enabled." },
      { error: null, baseOrigin: "", cookieSecure: true },
    ]);
  },
);

compatScenario(
  "static base URL initialization validates schemes and exposes the canonical origin",
  async (ctx) => {
    const oracle = await publishedBaseUrlUtilities();
    const inputs = ["http", "https", "HTTP", "HTTPS", "ftp", "file", "myapp", "ws"].flatMap(
      (scheme) =>
        [
          "localhost",
          "localhost:80",
          "localhost:443",
          "localhost:99999",
          "example.test",
          "Éxample.test",
          "127.1",
          "127.0.0.1",
          "[::1]",
          "[2001:DB8::1]:80",
          "[bad]",
          "invalid host",
          "example.test:0",
          "",
          "sub.example.test.",
          "localhost:",
        ].flatMap((authority) =>
          [
            "",
            "/",
            "/api/auth",
            "/something/../auth",
            "?query=x",
            "/path?query=x",
            "/%2E",
            "/callback#hash",
          ].map((path) => `${scheme}://${authority}${path}`),
        ),
    );

    const expected = inputs.map((config) => {
      const value = oracle({ operation: "static", config, trustProxy: false, loadEnv: false });
      if (typeof value === "string") {
        const url = new URL(value);
        return { error: null, baseOrigin: url.origin, cookieSecure: url.protocol === "https:" };
      }
      expect(value).toEqual({ error: expect.any(String) });
      return value;
    });
    const results = await initialize(
      ctx,
      inputs.map((baseURL) => ({ baseURL, reportBaseUrlError: true })),
    );
    expect(results).toEqual(expected);
  },
  [],
  60_000,
);
