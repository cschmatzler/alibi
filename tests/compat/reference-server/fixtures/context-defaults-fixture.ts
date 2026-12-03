import { DatabaseSync } from "node:sqlite";

import { betterAuth, type BetterAuthOptions } from "better-auth";

type Options = Pick<
  BetterAuthOptions,
  "baseURL" | "basePath" | "appName" | "session" | "account" | "advanced" | "trustedOrigins"
>;
type Probe = Options & { database?: boolean; secondaryStorage?: boolean };

async function observe({ database, secondaryStorage, ...options }: Probe, secret: string) {
  const sqlite = database ? new DatabaseSync(":memory:") : undefined;
  const cache = new Map<string, string>();
  try {
    const auth = betterAuth({
      secret,
      baseURL: "http://localhost:3000",
      ...options,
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
      logger: { level: "error" },
      telemetry: { enabled: false },
    });
    const context = await auth.$context;
    return {
      appName: context.appName,
      baseURL: context.baseURL,
      trustedOrigins: context.trustedOrigins,
      sessionConfig: context.sessionConfig,
      skipOriginCheck: context.skipOriginCheck,
      skipCSRFCheck: context.skipCSRFCheck,
      oauthConfig: {
        storeStateStrategy: context.oauthConfig.storeStateStrategy,
        skipStateCookieCheck: Boolean(context.oauthConfig.skipStateCookieCheck),
      },
      options: {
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
  for (const probe of probes) results.push(await observe(probe, secret));
  return Response.json(results);
}
