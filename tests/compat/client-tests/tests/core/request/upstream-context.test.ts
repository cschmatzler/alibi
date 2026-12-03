import { DatabaseSync } from "node:sqlite";

import type { BetterAuthOptions } from "better-auth";
import type { jwt } from "better-auth/plugins";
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
    name: "canonical base origin",
    suite: ["base context creation", "base URL origin extraction"],
    titles: [
      "should extract only origin from baseURL with path",
      "should extract origin from baseURL with query params",
      "should handle baseURL with port",
      "should handle https URLs",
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

async function initialize(
  ctx: ScenarioContext,
  probes: readonly unknown[],
  expectedJson?: Parameters<ScenarioContext["rawRequest"]>[0]["expectedJson"],
) {
  const result = await ctx.rawRequest({
    method: "POST",
    path: "/api/auth/__test/context-defaults",
    json: probes,
    expectedJson,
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

const jwtCacheSuite = ["base context creation", "session configuration"];
const jwtCacheAssertions = await selectedPinnedTests(path, digest, jwtCacheSuite, [
  "should require the JWT cookie-cache strategy for JWT plugin signing",
  "should reject remote signing for cookie-cache JWKS mode",
  "should warn when cookie-cache maxAge exceeds the JWKS grace period",
]);

const statelessAssertions = await selectedPinnedTests(
  path,
  digest,
  ["base context creation", "stateless mode"],
  [
    "should enable stateless mode by default",
    "should set stateless cookieCache maxAge to match custom session expiresIn",
    "should allow overriding stateless mode",
  ],
);

compatScenario(
  "pinned stateless initialization exposes configured cookie cache defaults",
  async (ctx) => {
    async function initBase(options: BetterAuthOptions = {}) {
      const [context] = await initialize(ctx, [{ ...options, reportSessionCache: true }]);
      return context;
    }
    await replayPinnedTests(statelessAssertions, { initBase, expect });
  },
);

compatScenario(
  "stateless startup retains explicit cache settings and derives omitted lifetimes",
  async (ctx) => {
    const cases = [];
    const expected = [];
    for (const expiresIn of [undefined, -1, 0, 1, 59, 60, 300, 3600, 86400, 604_800]) {
      for (const maxAge of [undefined, -2, -1, 0, 0.125, 1, 59, 60, 299, 300, 301, 604_800]) {
        for (const enabled of [undefined, false, true]) {
          for (const refreshCache of [undefined, false, true, { updateAge: 0 }]) {
            cases.push({
              reportSessionCache: true,
              session: { expiresIn, cookieCache: { maxAge, enabled, refreshCache } },
            });
            expected.push({
              strategy: "jwe",
              enabled: enabled ?? true,
              maxAge: maxAge ?? (expiresIn || 604_800),
              refreshCache: refreshCache ?? true,
            });
          }
        }
      }
    }
    const results = await initialize(ctx, cases);
    expect(
      results.map(
        (result) =>
          (result as { options: { session: { cookieCache: unknown } } }).options.session
            .cookieCache,
      ),
    ).toEqual(expected);
  },
  [],
  60_000,
);

compatScenario("pinned JWT session-cache initialization assertions", async (ctx) => {
  // The fixture constructs the plugin so constructor errors are observed there.
  function configureJwt(options: Parameters<typeof jwt>[0]) {
    return { id: "jwt", options };
  }
  async function initBase(options: BetterAuthOptions) {
    const plugin = options.plugins?.find((plugin) => plugin.id === "jwt") as ReturnType<
      typeof configureJwt
    >;
    const cookie = options.session?.cookieCache;
    const [result] = await initialize(ctx, [
      {
        jwtCacheStartup: {
          sessionCookieCache: plugin.options?.sessionCookieCache,
          cookieEnabled: cookie?.enabled,
          cookieStrategy: cookie?.strategy,
          cookieMaxAge: cookie?.maxAge,
          remoteSigning: Boolean(plugin.options?.jwt?.sign),
          remoteUrl: plugin.options?.jwks?.remoteUrl,
          gracePeriod: plugin.options?.jwks?.gracePeriod,
        },
      },
    ]);
    const { error, logs } = result as { error: string | null; logs: { message: string }[] };
    if (error) throw new Error(error);
    for (const { message } of logs) options.logger?.log?.("warn", message);
  }
  await replayPinnedTests(jwtCacheAssertions, { initBase, jwt: configureJwt, vi, expect });
});

const invalidCookieStrategy =
  '`jwt({ sessionCookieCache: true })` requires `session.cookieCache.strategy = "jwt"`.';
const remoteManagedCookie =
  "`jwt({ sessionCookieCache: true })` requires locally managed JWT plugin keys and does not support `jwt.sign`.";

compatScenario(
  "JWKS constructor diagnostics precede managed session cookie validation",
  async (ctx) => {
    const probes = [];
    const expected = [];
    for (const cookieStrategy of [undefined, "compact", "jwe", "jwt"]) {
      for (const sessionCookieCache of [false, true]) {
        for (const remoteUrl of [undefined, "", "https://jwks.fixture.test/keys"]) {
          for (const remoteSigning of [false, true]) {
            for (const jwksPath of [undefined, "", "relative", "/valid", "/invalid/../keys"]) {
              probes.push({
                jwtCacheStartup: {
                  cookieStrategy,
                  sessionCookieCache,
                  remoteUrl,
                  remoteSigning,
                  jwksPath,
                },
              });
              let error: string | null = null;
              if (remoteSigning && !remoteUrl) {
                error = "options.jwks.remoteUrl must be set when using options.jwt.sign";
              } else if (
                jwksPath !== undefined &&
                (!jwksPath.startsWith("/") || jwksPath.includes(".."))
              ) {
                error =
                  "options.jwks.jwksPath must be a non-empty string starting with '/' and not contain '..'";
              } else if (sessionCookieCache) {
                if (cookieStrategy !== "jwt") error = invalidCookieStrategy;
                else if (remoteSigning) error = remoteManagedCookie;
              }
              expected.push({ error, logs: [] });
            }
          }
        }
      }
    }
    await initialize(ctx, probes, expected);
  },
);

compatScenario(
  "managed session cache warnings compare cookie lifetimes against configured key grace",
  async (ctx) => {
    const probes = [];
    const expected = [];
    for (const database of [false, true]) {
      for (const cookieEnabled of [false, true]) {
        for (const sessionCookieCache of [false, true]) {
          for (const cookieMaxAge of [
            undefined,
            -1,
            0,
            0.125,
            1,
            299,
            300,
            301,
            604_800,
            2_591_999,
            2_592_000,
            2_592_001,
          ]) {
            for (const gracePeriod of [
              undefined,
              -1,
              0,
              1,
              299,
              300,
              301,
              604_800,
              2_591_999,
              2_592_000,
              2_592_001,
            ]) {
              probes.push({
                jwtCacheStartup: {
                  database,
                  cookieStrategy: "jwt",
                  cookieEnabled,
                  sessionCookieCache,
                  cookieMaxAge,
                  gracePeriod,
                },
              });
              const lifetime = (cookieMaxAge ?? (database ? 300 : 604_800)) || 300;
              const warning =
                sessionCookieCache && gracePeriod !== undefined && lifetime > gracePeriod;
              expected.push({
                error: null,
                logs: warning
                  ? [
                      {
                        level: "warn",
                        message: `[better-auth] \`session.cookieCache.maxAge\` (${lifetime}s) exceeds the JWT plugin JWKS grace period (${gracePeriod}s). Rotated keys may stop verifying cookie-cache JWTs before the cookie expires.`,
                      },
                    ]
                  : [],
              });
            }
          }
        }
      }
    }
    await initialize(ctx, probes, expected);
  },
  [],
  60_000,
);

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
    const expected = probes.map(({ database, secondaryStorage, appName, session }) => {
      const stateful = database || secondaryStorage;
      const expiresIn = session.expiresIn || 604_800;
      const maxAge = (session.cookieCache.maxAge ?? (stateful ? 300 : expiresIn)) || 300;
      const refresh = session.cookieCache.refreshCache ?? !stateful;
      const cookieRefreshCache =
        stateful || refresh === false
          ? false
          : {
              enabled: true,
              updateAge: typeof refresh === "object" ? refresh.updateAge : Math.floor(maxAge * 0.2),
            };
      return {
        appName: appName || "Better Auth",
        baseURL: "http://localhost:3000/api/auth",
        trustedOrigins: ["http://localhost:3000"],
        trustedProviders: [],
        cookieSecure: false,
        cookieName: "better-auth.session_token",
        sessionConfig: { expiresIn, freshAge: 86400, updateAge: 86400, cookieRefreshCache },
        skipOriginCheck: false,
        skipCSRFCheck: false,
        oauthConfig: {
          storeStateStrategy: stateful ? "database" : "cookie",
          skipStateCookieCheck: false,
        },
        options: { baseURL: "http://localhost:3000", account: { storeAccountCookie: !database } },
      };
    });
    await initialize(ctx, probes, expected);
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
      if (value && typeof value === "object" && "error" in value) return value;
      throw new Error("Missing static base URL validation result");
    });
    await initialize(
      ctx,
      inputs.map((baseURL) => ({ baseURL, reportBaseUrlError: true })),
      expected,
    );
  },
  [],
  60_000,
);

compatScenario(
  "startup preserves the full auth URL separately from its canonical origin",
  async (ctx) => {
    const published = await publishedBaseUrlUtilities();
    const probes = [
      "http://localhost:3000",
      "HTTPS://EXAMPLE.test:443",
      "https://[::1]:8080",
    ].flatMap((origin) =>
      ["", "/", "/mount", "/mount/", "/relative/../mount"].flatMap((path) =>
        ["", "?fixture=value", "#fragment", "?fixture=value#fragment"].flatMap((tail) =>
          ["/api/auth", "/other", "/"].map((basePath) => ({
            baseURL: `${origin}${path}${tail}`,
            basePath,
          })),
        ),
      ),
    );
    const outputs = await initialize(ctx, probes);
    expect(
      outputs.map((output) => {
        const observed = output as { baseURL: string; options: { baseURL: string } };
        return [observed.baseURL, observed.options.baseURL];
      }),
    ).toEqual(
      probes.map(({ baseURL, basePath }) => {
        const resolved = published({
          operation: "static",
          config: baseURL,
          path: basePath,
          trustProxy: false,
          loadEnv: false,
        });
        if (typeof resolved !== "string") throw new Error("Missing published startup URL");
        return [resolved, new URL(resolved).origin];
      }),
    );
  },
  [],
  60_000,
);

compatScenario(
  "plugin initialization changes reach later plugins and HTTP dispatch in order",
  async (ctx) => {
    const probes = [];
    const expected = [];
    const names = [null, "", "Setup A", "Setup B", "Setup 🙂", "Setup 例"];
    for (const appName of [undefined, "", "Application", "Another App", "App 🙂"]) {
      for (const first of names) {
        for (const second of names) {
          for (const third of names) {
            const pluginAppNames = [first, second, third];
            probes.push({
              appName,
              pluginAppNames,
              request: {
                url: "http://localhost:3000/api/auth/observed-origin",
                includeAppName: true,
              },
            });
            let selected = appName || "Better Auth";
            const initAppNames = pluginAppNames.map((name) => {
              const before = selected;
              selected = name ?? before;
              return before;
            });
            expected.push({ appName: selected, initAppNames, requestAppName: selected });
          }
        }
      }
    }
    const results = await initialize(ctx, probes);
    expect(
      results.map((result) => {
        const observed = result as {
          appName: string;
          initAppNames: string[];
          resolvedRequest: { appName: string };
        };
        return {
          appName: observed.appName,
          initAppNames: observed.initAppNames,
          requestAppName: observed.resolvedRequest.appName,
        };
      }),
    ).toEqual(expected);
  },
  [],
  60_000,
);

compatScenario(
  "request-specific trusted origins replace the startup callback result",
  async (ctx) => {
    const shared = "https://shared.example.test";
    const initial = "https://startup.example.test";
    const expectedForRequest = "https://request.example.test";
    const disallowed = "https://elsewhere.example.test";
    const results = await initialize(ctx, [
      {
        baseURL: "http://localhost:3000",
        trustedOrigins: [shared],
        resolvedTrustedOrigins: {
          initial: ["", initial],
          request: [expectedForRequest, ""],
        },
        request: {
          url: "http://localhost:3000/api/auth/observed-origin",
          checkOrigins: [shared, initial, expectedForRequest, disallowed],
        },
      },
    ]);
    expect(results).toMatchObject([
      {
        trustedOrigins: ["http://localhost:3000", shared, initial],
        resolvedRequest: { originVerdicts: [true, false, true, false] },
      },
    ]);
  },
);

type DirectCall = {
  url?: string;
  requestHeaders?: Record<string, string>;
  headers?: Record<string, string>;
};

const directCalls: DirectCall[] = [
  {},
  { headers: {} },
  { headers: { "x-marker": "without-host" } },
  { headers: { host: "exact.fixture.test", "x-marker": "host" } },
  { headers: { host: "localhost:8080", "x-marker": "loopback" } },
  { headers: { host: "unlisted.fixture.test", "x-marker": "unlisted" } },
  { headers: { "x-forwarded-host": "tenant.preview.fixture.test", "x-marker": "forwarded-host" } },
  {
    headers: {
      host: "exact.fixture.test",
      "x-forwarded-host": "tenant.preview.fixture.test",
      "x-forwarded-proto": "http",
      "x-marker": "proxy",
    },
  },
  {
    url: "https://exact.fixture.test/physical?entry=1",
    headers: { host: "unlisted.fixture.test", "x-marker": "logical" },
    requestHeaders: { "x-marker": "physical" },
  },
  {
    url: "http://tenant.preview.fixture.test/physical?entry=2",
    requestHeaders: { host: "exact.fixture.test", "x-marker": "physical-host" },
  },
  { url: "https://unlisted.fixture.test/physical?entry=3" },
];

const allowedHosts = [
  "exact.fixture.test",
  "*.preview.fixture.test",
  "localhost:8080",
  "https://explicit.fixture.test",
];
const noDirectSource =
  "Dynamic baseURL could not be resolved for this direct auth.api call. Pass `headers: request.headers` (or `request`) to the call, or add `fallback` to your baseURL config.";

compatScenario("dynamic startup rejects an empty allowlist even with a fallback", async (ctx) => {
  await initialize(
    ctx,
    [undefined, "https://fallback.fixture.test"].map((fallback) => ({
      reportBaseUrlError: true,
      directContext: { baseURL: { allowedHosts: [], fallback }, calls: [] },
    })),
    Array.from({ length: 2 }, () => ({
      error:
        'baseURL.allowedHosts cannot be empty. Provide at least one allowed host pattern (e.g., ["myapp.com", "*.vercel.app"]).',
    })),
  );
});

for (const [fallbackLabel, fallback] of [
  ["without a fallback", undefined],
  ["with an HTTPS fallback", "https://fallback.fixture.test"],
  ["with a mounted HTTP fallback", "http://fallback.fixture.test/alternate"],
] as const) {
  compatScenario(
    `direct dynamic trust callbacks preserve their request source ${fallbackLabel}`,
    async (ctx) => {
      const probes = [];
      const expected = [];
      for (const protocol of [undefined, "auto", "http", "https"] as const) {
        const trustedOrigins = allowedHosts.flatMap((host) =>
          host.includes("://")
            ? [host]
            : [
                ...(protocol !== "http" ? [`https://${host}`] : []),
                ...(protocol === "http" || protocol === "auto" || host === "localhost:8080"
                  ? [`http://${host}`]
                  : []),
              ],
        );
        if (fallback) trustedOrigins.push(new URL(fallback).origin);
        trustedOrigins.push("https://configured.fixture.test");
        const startup = {
          baseURL: "",
          trustedOrigins: [...trustedOrigins, "https://initial.fixture.test"],
          cookieDomain: null,
        };
        for (const trustProxy of [false, true]) {
          for (const crossSubdomain of [false, true]) {
            for (const baselinePath of [undefined, "/custom-auth"]) {
              probes.push({
                directContext: {
                  baseURL: { allowedHosts, fallback, protocol },
                  baselinePath,
                  crossSubdomain,
                  trustProxy,
                  calls: directCalls,
                },
              });
              const receipts: ({ method: string; url: string; marker: string | null } | null)[] = [
                null,
              ];
              const results = directCalls.map(
                ({
                  url,
                  headers,
                  requestHeaders,
                }): Record<string, string | boolean | number | string[] | null> => {
                  const hasSource = Boolean(url || headers?.host || headers?.["x-forwarded-host"]);
                  const sourceHeaders = url ? requestHeaders : headers;
                  const host =
                    (trustProxy ? sourceHeaders?.["x-forwarded-host"] : undefined) ??
                    sourceHeaders?.host ??
                    (url ? new URL(url).host : undefined);
                  const known = host !== undefined && host !== "unlisted.fixture.test";
                  if (!fallback && !known) {
                    const error = !hasSource
                      ? noDirectSource
                      : host === undefined
                        ? "Could not determine host from request headers. Please provide a fallback URL in your baseURL config."
                        : `Host "${host}" is not in the allowed hosts list. Allowed hosts: ${allowedHosts.join(", ")}. Add this host to your allowedHosts config or provide a fallback URL.`;
                    return { error, status: 500 };
                  }
                  const scheme =
                    protocol === "http" || protocol === "https"
                      ? protocol
                      : ((trustProxy ? sourceHeaders?.["x-forwarded-proto"] : undefined) ??
                        (url ? new URL(url).protocol.slice(0, -1) : undefined) ??
                        (host === "localhost:8080" ? "http" : "https"));
                  const base = new URL(known ? `${scheme}://${host}` : fallback!);
                  const baseURL = `${base.origin}${base.pathname === "/" ? (baselinePath ?? "/api/auth") : base.pathname}`;
                  const secure = crossSubdomain ? base.protocol === "https:" : protocol !== "http";
                  receipts.push(
                    hasSource
                      ? {
                          method: url ? "POST" : "GET",
                          url: url ?? baseURL,
                          marker: sourceHeaders?.["x-marker"] ?? null,
                        }
                      : null,
                  );
                  return {
                    baseURL,
                    cookieName: `${secure ? "__Secure-" : ""}better-auth.session_token`,
                    cookieSecure: secure,
                    cookieDomain: crossSubdomain ? base.hostname : null,
                    initialTrusted: !hasSource,
                    requestTrusted: hasSource,
                    trustedOrigins: [
                      ...trustedOrigins,
                      hasSource ? "https://request.fixture.test" : "https://initial.fixture.test",
                    ],
                    trustedProviders: [hasSource ? "request" : "initial"],
                    requestPresent: Boolean(url),
                    marker: headers?.["x-marker"] ?? null,
                  };
                },
              );
              expected.push({
                startup,
                results,
                origins: receipts,
                providers: receipts,
                callbackOrder: receipts.flatMap(() => ["origins", "providers"]),
              });
            }
          }
        }
      }
      await initialize(ctx, probes, expected);
    },
  );
}
