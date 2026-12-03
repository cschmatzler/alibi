import { DatabaseSync } from "node:sqlite";

import {
  extendOAuthProvider,
  oauthProvider,
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
} from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { APIError } from "better-auth/api";
import { jwt } from "better-auth/plugins";

type StartupOptions = {
  baseURL?: string | { allowedHosts: string[]; protocol: "http" | "https"; fallback?: string };
  storage?: "memory" | "serial";
  plugins: (
    | { kind: "jwt"; options?: Parameters<typeof jwt>[0] }
    | { kind: "oauth"; options: Parameters<typeof oauthProvider>[0] }
    | {
        kind: "companion";
        id: string;
        extensions: {
          method: string;
          assertionTypes?: string[];
          discovery?: boolean;
          repeated?: boolean;
        }[];
      }
  )[];
  probe?: "oauth" | "openid" | "register";
  secondaryStorage?: boolean;
  session?: { storeSessionInDatabase: boolean };
};

export function oauthProviderDiscoveryControl(baseURL: string) {
  const secret = "oauth-provider-discovery-fixture-secret-with-32-chars";
  const provider = () => oauthProvider({ loginPage: "/login", consentPage: "/consent" });
  const dynamic = betterAuth({
    secret,
    baseURL: {
      allowedHosts: ["tenant.example.com", "tenant-2.example.com"],
      protocol: "https",
      fallback: "https://fallback.example.com",
    },
    plugins: [provider(), jwt()],
  });
  return async (request: Request) => {
    const input = (await request.json()) as
      | { startup: StartupOptions }
      | { kind: "oauth" | "openid"; url: string; method?: string; headers?: HeadersInit };
    if ("startup" in input) {
      const opts = input.startup;
      const database =
        opts.probe || opts.storage === "memory" ? undefined : new DatabaseSync(":memory:");
      let phase = "startup";
      try {
        const auth = betterAuth({
          secret,
          database,
          baseURL: opts.baseURL ?? baseURL,
          ...(opts.storage === "serial"
            ? { advanced: { database: { generateId: "serial" } } }
            : {}),
          plugins: opts.plugins.map((plugin) =>
            plugin.kind === "jwt"
              ? jwt(plugin.options)
              : plugin.kind === "companion"
                ? {
                    id: plugin.id,
                    init(ctx: Parameters<typeof extendOAuthProvider>[0]) {
                      for (const contribution of plugin.extensions) {
                        const { method, assertionTypes, discovery, repeated } = contribution;
                        const extension = {
                          clientAuthentication: {
                            [method]: {
                              assertionTypes,
                              authenticate: async () => ({ clientId: "client" }),
                            },
                          },
                          ...(discovery && {
                            clientDiscovery: {
                              id: "metadata-fixture",
                              matches: () => false,
                              resolve: async () => null,
                              discoveryMetadata: { companion_discovery: true },
                            },
                          }),
                        };
                        extendOAuthProvider(ctx, extension);
                        if (repeated) extendOAuthProvider(ctx, extension);
                      }
                    },
                  }
                : oauthProvider({
                    ...plugin.options,
                    extensions: plugin.options.extensions?.map((extension) => ({
                      ...extension,
                      ...(extension.clientDiscovery && {
                        clientDiscovery: [
                          {
                            id: "metadata-fixture",
                            matches: () => false,
                            resolve: async () => null,
                          },
                        ],
                      }),
                      ...(extension.clientAuthentication && {
                        clientAuthentication: Object.fromEntries(
                          Object.entries(extension.clientAuthentication).map(
                            ([method, strategy]) => [
                              method,
                              { ...strategy, authenticate: async () => ({ clientId: "client" }) },
                            ],
                          ),
                        ),
                      }),
                    })),
                  }),
          ),
          secondaryStorage: opts.secondaryStorage
            ? { get: async () => null, set: async () => {}, delete: async () => {} }
            : undefined,
          session: opts.session,
        });
        await auth.$context;
        if (opts.probe === undefined) return Response.json({ ready: true });
        phase = "metadata";
        const document =
          opts.probe === "oauth"
            ? await auth.api.getOAuthServerConfig()
            : opts.probe === "openid"
              ? await auth.api.getOpenIdConfig()
              : await auth.api.registerOAuthClient({
                  body: { redirect_uris: ["https://example.com/callback"] },
                });
        return Response.json({ ready: true, document });
      } catch (error) {
        return Response.json({
          ready: false,
          ...(opts.probe && { phase }),
          ...(error instanceof APIError
            ? { status: error.statusCode }
            : { error: (error as Error).message }),
        });
      } finally {
        database?.close();
      }
    }
    const wrapper =
      input.kind === "oauth" ? oauthProviderAuthServerMetadata : oauthProviderOpenIdConfigMetadata;
    return wrapper(dynamic, { headers: input.headers })(
      new Request(input.url, { method: input.method }),
    );
  };
}
