import { DatabaseSync } from "node:sqlite";

import { apiKey } from "@better-auth/api-key";
import { betterAuth, type BetterAuthOptions, type BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { jwt } from "better-auth/plugins";

import contextSecrets from "../../fixtures/context-secrets.json" with { type: "json" };

type Options = Pick<
  BetterAuthOptions,
  "baseURL" | "basePath" | "appName" | "session" | "account" | "advanced" | "trustedOrigins"
>;
type SecretSetup = "ambient" | "empty" | "explicit" | "managed";
type Probe = Options & {
  database?: boolean;
  secondaryStorage?: boolean;
  secretSetup?: SecretSetup;
  resolvedTrustedProviders?: string[];
  apiKeyConfigurationIds?: (string | null)[];
  reportBaseUrlError?: boolean;
  reportSessionCache?: boolean;
  resolvedTrustedOrigins?: { initial: string[]; request: string[] };
  request?: {
    url: string;
    headers?: Record<string, string>;
    checkOrigins?: string[];
    includeAppName?: boolean;
  };
  pluginAppNames?: (string | null)[];
  jwtCacheStartup?: {
    database?: boolean;
    sessionCookieCache?: boolean;
    cookieEnabled?: boolean;
    cookieStrategy?: "compact" | "jwt" | "jwe";
    cookieMaxAge?: number;
    remoteSigning?: boolean;
    remoteUrl?: string;
    jwksPath?: string;
    gracePeriod?: number;
  };
  directContext?: {
    baseURL: Exclude<BetterAuthOptions["baseURL"], string | undefined>;
    baselinePath?: string;
    crossSubdomain?: boolean;
    trustProxy?: boolean;
    calls: DirectCall[];
  };
};

async function observeJwtCacheStartup(
  input: NonNullable<Probe["jwtCacheStartup"]>,
  secret: string,
) {
  const database = input.database ? new DatabaseSync(":memory:") : undefined;
  const logs: { level: string; message: string }[] = [];
  try {
    const auth = betterAuth({
      secret,
      baseURL: "http://localhost:3000",
      database,
      session: {
        cookieCache: {
          enabled: input.cookieEnabled,
          strategy: input.cookieStrategy,
          maxAge: input.cookieMaxAge,
        },
      },
      plugins: [
        jwt({
          sessionCookieCache: input.sessionCookieCache,
          jwks: {
            remoteUrl: input.remoteUrl,
            keyPairConfig: { alg: "RS256" },
            jwksPath: input.jwksPath,
            gracePeriod: input.gracePeriod,
          },
          ...(input.remoteSigning && {
            jwt: {
              sign: async () => {
                throw new Error("Startup must not sign a token");
              },
            },
          }),
        }),
      ],
      logger: {
        log(level, message) {
          if (message.startsWith("[better-auth] `session.cookieCache.maxAge`"))
            logs.push({ level, message });
        },
      },
      telemetry: { enabled: false },
    });
    await auth.$context;
    return { error: null, logs };
  } catch (error) {
    if (!(error instanceof Error) || error.name !== "BetterAuthError") throw error;
    return { error: error.message, logs };
  } finally {
    database?.close();
  }
}

type DirectCall = {
  url?: string;
  headers?: Record<string, string>;
  requestHeaders?: Record<string, string>;
};

async function observeDirectContext(config: NonNullable<Probe["directContext"]>, secret: string) {
  function observation(request?: Request) {
    return request
      ? { method: request.method, url: request.url, marker: request.headers.get("x-marker") }
      : null;
  }
  const origins: ReturnType<typeof observation>[] = [];
  const providers: ReturnType<typeof observation>[] = [];
  const callbackOrder: string[] = [];
  const auth = betterAuth({
    secret,
    baseURL: config.baseURL,
    basePath: config.baselinePath,
    advanced: {
      trustedProxyHeaders: config.trustProxy,
      crossSubDomainCookies: { enabled: config.crossSubdomain ?? false },
    },
    trustedOrigins(request) {
      callbackOrder.push("origins");
      origins.push(observation(request));
      return [
        "https://configured.fixture.test",
        request ? "https://request.fixture.test" : "https://initial.fixture.test",
      ];
    },
    account: {
      accountLinking: {
        trustedProviders(request) {
          callbackOrder.push("providers");
          providers.push(observation(request));
          return [request ? "request" : "initial", ""];
        },
      },
    },
    plugins: [
      {
        id: "direct-context",
        endpoints: {
          observeDirect: createAuthEndpoint("/observe-direct", { method: "POST" }, async (ctx) => {
            const cookie = ctx.context.authCookies.sessionToken;
            return ctx.json({
              baseURL: ctx.context.baseURL,
              cookieName: cookie.name,
              cookieSecure: cookie.attributes.secure ?? false,
              cookieDomain: cookie.attributes.domain ?? null,
              initialTrusted: ctx.context.isTrustedOrigin("https://initial.fixture.test"),
              requestTrusted: ctx.context.isTrustedOrigin("https://request.fixture.test"),
              trustedOrigins: ctx.context.trustedOrigins,
              trustedProviders: ctx.context.trustedProviders,
              requestPresent: Boolean(ctx.request),
              marker: new Headers(ctx.headers).get("x-marker"),
            });
          }),
        },
      },
    ],
    logger: { level: "error" },
    telemetry: { enabled: false },
  });
  const context = await auth.$context;
  const startup = {
    baseURL: context.baseURL,
    trustedOrigins: context.trustedOrigins,
    cookieDomain: context.authCookies.sessionToken.attributes.domain ?? null,
  };
  const results = [];
  for (const { url, headers, requestHeaders } of config.calls) {
    const request = url ? new Request(url, { method: "POST", headers: requestHeaders }) : undefined;
    try {
      results.push(await auth.api.observeDirect({ headers, request, asResponse: false }));
    } catch (error) {
      if (!(error instanceof APIError)) throw error;
      results.push({ error: error.message, status: error.statusCode });
    }
  }
  return { startup, results, origins, providers, callbackOrder };
}

function keyName(key: string | undefined) {
  return Object.entries(contextSecrets).find(([, candidate]) => key === candidate)?.[0] ?? null;
}

async function observe(
  {
    database,
    secondaryStorage,
    secretSetup,
    request,
    pluginAppNames = [],
    reportSessionCache,
    resolvedTrustedOrigins,
    resolvedTrustedProviders,
    ...options
  }: Probe,
  fixtureSecret: string,
) {
  const secret =
    secretSetup === "ambient"
      ? undefined
      : secretSetup === "empty"
        ? ""
        : secretSetup
          ? contextSecrets.explicit
          : fixtureSecret;
  const sqlite = database ? new DatabaseSync(":memory:") : undefined;
  const cache = new Map<string, string>();
  const initAppNames: string[] = [];
  const plugins: BetterAuthPlugin[] = pluginAppNames.map((name, index) => ({
    id: `app-name-initializer-${index}`,
    init(context) {
      initAppNames.push(context.appName);
      if (name !== null) return { context: { appName: name } };
    },
  }));
  if (request) {
    plugins.push({
      id: "context-origin",
      endpoints: {
        contextOrigin: createAuthEndpoint("/observed-origin", { method: "GET" }, async (ctx) => {
          const transportOrigin = new URL(request.url).origin;
          return ctx.json({
            baseURL: ctx.context.baseURL,
            cookieName: ctx.context.authCookies.sessionToken.name,
            transportTrusted: ctx.context.isTrustedOrigin(transportOrigin),
            configuredTrusted: ctx.context.isTrustedOrigin("https://app.example.test"),
            ...(request.checkOrigins?.length && {
              originVerdicts: request.checkOrigins.map((value) =>
                ctx.context.isTrustedOrigin(value),
              ),
            }),
            ...(request.includeAppName && { appName: ctx.context.appName }),
          });
        }),
      },
    });
  }
  try {
    const auth = betterAuth({
      secret,
      ...(secretSetup === "managed" && {
        secrets: [{ version: 8, value: contextSecrets.configured }],
      }),
      baseURL: "http://localhost:3000",
      ...options,
      rateLimit: { enabled: false },
      ...(resolvedTrustedOrigins && {
        trustedOrigins: async (request?: Request) => [
          ...(Array.isArray(options.trustedOrigins) ? options.trustedOrigins : []),
          ...(request ? resolvedTrustedOrigins.request : resolvedTrustedOrigins.initial),
        ],
      }),
      ...(resolvedTrustedProviders && {
        account: {
          ...options.account,
          accountLinking: {
            ...options.account?.accountLinking,
            trustedProviders: async () => resolvedTrustedProviders,
          },
        },
      }),
      ...(sqlite && { database: sqlite }),
      ...(secondaryStorage && {
        secondaryStorage: {
          async get(key) {
            return cache.get(key) ?? null;
          },
          async getAndDelete(key) {
            const value = cache.get(key) ?? null;
            cache.delete(key);
            return value;
          },
          async increment(key) {
            const value = Number(cache.get(key) ?? 0) + 1;
            cache.set(key, String(value));
            return value;
          },
          async set(key, value) {
            cache.set(key, value);
          },
          async delete(key) {
            cache.delete(key);
          },
        },
      }),
      ...(plugins.length > 0 && { plugins }),
      logger: { level: "error" },
      telemetry: { enabled: false },
    });
    const context = await auth.$context;
    const managed = typeof context.secretConfig === "object" ? context.secretConfig : undefined;
    const resolvedRequest = request
      ? await (await auth.handler(new Request(request.url, { headers: request.headers }))).json()
      : undefined;
    return {
      ...(request && { resolvedRequest }),
      ...(initAppNames.length > 0 && { initAppNames }),
      ...(secretSetup && {
        secrets: {
          current: keyName(context.secret),
          version: managed?.currentVersion ?? null,
          retained: [...(managed?.keys.values() ?? [])].map(keyName),
          legacy: keyName(managed?.legacySecret),
        },
      }),
      appName: context.appName,
      baseURL: context.baseURL,
      trustedOrigins: context.trustedOrigins,
      trustedProviders: context.trustedProviders,
      cookieSecure: context.authCookies.sessionToken.attributes.secure ?? false,
      cookieName: context.authCookies.sessionToken.name,
      sessionConfig: context.sessionConfig,
      skipOriginCheck: context.skipOriginCheck,
      skipCSRFCheck: context.skipCSRFCheck,
      oauthConfig: {
        storeStateStrategy: context.oauthConfig.storeStateStrategy,
        skipStateCookieCheck: Boolean(context.oauthConfig.skipStateCookieCheck),
      },
      options: {
        baseURL: context.options.baseURL,
        account: { storeAccountCookie: context.options.account?.storeAccountCookie === true },
        ...(reportSessionCache && {
          session: { cookieCache: context.options.session?.cookieCache },
          ...(context.options.database && { database: true }),
        }),
      },
    };
  } finally {
    sqlite?.close();
  }
}

export async function contextDefaultsFixture(request: Request, secret: string) {
  const probes = (await request.json()) as Probe[];
  const results = [];
  for (const {
    apiKeyConfigurationIds,
    directContext,
    jwtCacheStartup,
    reportBaseUrlError,
    ...probe
  } of probes) {
    if (jwtCacheStartup) {
      results.push(await observeJwtCacheStartup(jwtCacheStartup, secret));
    } else if (directContext) {
      try {
        results.push(await observeDirectContext(directContext, secret));
      } catch (error) {
        if (!(error instanceof Error) || error.name !== "BetterAuthError") {
          throw error;
        }
        results.push({ error: error.message });
      }
    } else if (apiKeyConfigurationIds) {
      try {
        const plugin = apiKey(
          apiKeyConfigurationIds.map((id) => (id === null ? {} : { configId: id })),
        );
        const auth = betterAuth({
          secret,
          baseURL: "http://localhost:3000",
          plugins: [plugin],
          logger: { level: "error" },
          telemetry: { enabled: false },
        });
        await auth.$context;
        results.push({ error: null });
      } catch (error) {
        if (!(error instanceof Error) || error.name !== "BetterAuthError") throw error;
        results.push({ error: error.message });
      }
    } else if (reportBaseUrlError) {
      try {
        const observation = await observe(probe, secret);
        results.push({
          error: null,
          baseOrigin: observation.options.baseURL,
          cookieSecure: observation.cookieSecure,
        });
      } catch (error) {
        if (!(error instanceof Error) || error.name !== "BetterAuthError") throw error;
        results.push({ error: error.message });
      }
    } else {
      results.push(await observe(probe, secret));
    }
  }
  return Response.json(results);
}
