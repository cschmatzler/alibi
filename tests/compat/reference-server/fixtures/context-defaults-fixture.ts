import { DatabaseSync } from "node:sqlite";

import { apiKey } from "@better-auth/api-key";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";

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
  resolvedTrustedOrigins?: { initial: string[]; request: string[] };
  request?: { url: string; headers?: Record<string, string>; checkOrigins?: string[] };
};

function keyName(key: string | undefined) {
  return Object.entries(contextSecrets).find(([, candidate]) => key === candidate)?.[0] ?? null;
}

async function observe(
  {
    database,
    secondaryStorage,
    secretSetup,
    request,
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
  try {
    const auth = betterAuth({
      secret,
      ...(secretSetup === "managed" && {
        secrets: [{ version: 8, value: contextSecrets.configured }],
      }),
      baseURL: "http://localhost:3000",
      ...options,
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
      ...(request && {
        plugins: [
          {
            id: "context-origin",
            endpoints: {
              contextOrigin: createAuthEndpoint(
                "/observed-origin",
                { method: "GET" },
                async (ctx) => {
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
                  });
                },
              ),
            },
          },
        ],
      }),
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
      },
    };
  } finally {
    sqlite?.close();
  }
}

export async function contextDefaultsFixture(request: Request, secret: string) {
  const probes = (await request.json()) as Probe[];
  const results = [];
  for (const { apiKeyConfigurationIds, reportBaseUrlError, ...probe } of probes) {
    if (apiKeyConfigurationIds) {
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
