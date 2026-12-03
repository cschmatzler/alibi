import { readFileSync } from "node:fs";

import { betterAuth, type BetterAuthOptions } from "better-auth";
import {
  auth0,
  genericOAuth,
  gumroad,
  hubspot,
  keycloak,
  line,
  microsoftEntraId,
  okta,
  patreon,
  slack,
  yandex,
} from "better-auth/plugins/generic-oauth";

import { serveFixture } from "../http.ts";
export async function genericDiscoveryFixture(base: BetterAuthOptions) {
  let control: Record<string, any> = {};
  const receipts: unknown[] = [];
  const transport = await serveFixture({
    port: 0,
    async fetch(request): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;
      if (path === "/metadata/keys") {
        return Response.json(
          JSON.parse(readFileSync("../../../tests/fixtures/one-tap/jwks.json", "utf8")),
        );
      }
      if (path.startsWith("/metadata/")) {
        const mode = path.split("/").at(-1)!;
        receipts.push({ path: "/metadata", mode, header: request.headers.get("x-discovery") });
        if (
          ["failed", "fallback", "required"].includes(mode) ||
          (mode === "flaky" && control.discoveryUp !== true)
        ) {
          return Response.json({ error: "metadata failed" }, { status: 503 });
        }
        return Response.json({
          authorization_endpoint: "https://discovered.example.invalid/authorize",
          token_endpoint: `${transport.url}token/discovered`,
          userinfo_endpoint: `${transport.url}user/discovered`,
          end_session_endpoint: "https://discovered.example.invalid/logout",
          ...(mode === "invalid-issuer" ? { issuer: "not a url" } : {}),
          ...(mode === "numeric-issuer" ? { issuer: 123 } : {}),
          ...(mode === "object-issuer"
            ? { issuer: { value: "https://issuer.example.invalid" } }
            : {}),
          ...(mode === "zero-issuer" ? { issuer: 0 } : {}),
          ...(mode === "invalid-jwks"
            ? { issuer: "https://issuer.example.invalid", jwks_uri: "http://[bad" }
            : {}),
          ...(["oidc", "nonce-unbound", "preset"].includes(mode)
            ? {
                issuer: "https://issuer.example.invalid",
                jwks_uri: "keys",
                id_token_signing_alg_values_supported: ["RS256"],
              }
            : {}),
        });
      }
      if (path.startsWith("/token/")) {
        const raw = await request.text();
        receipts.push({
          path,
          authorization: request.headers.get("authorization"),
          grantHeader: request.headers.get("x-grant"),
          body: [...new URLSearchParams(raw)],
          raw,
        });
        return Response.json(
          control.tokenResponse ?? {
            access_token: "discovery-access",
            refresh_token: "discovery-refresh",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "profile",
          },
          { status: control.tokenStatus ?? 200 },
        );
      }
      receipts.push({ path, authorization: request.headers.get("authorization") });
      return Response.json(
        control.profile ?? {
          id: "discovery-subject",
          sub: "oidc-subject",
          email: "discovery@example.invalid",
          email_verified: true,
          name: "Discovery Name",
        },
        { status: control.userStatus ?? 200 },
      );
    },
  });
  const profiles = new Map<string, ReturnType<typeof betterAuth>>();
  for (const mode of [
    "success",
    "static-params",
    "response-type",
    "expiry-positive",
    "expiry-zero",
    "expiry-negative",
    "custom-token",
    "custom-token-error",
    "override",
    "failed",
    "fallback",
    "invalid-issuer",
    "numeric-issuer",
    "object-issuer",
    "zero-issuer",
    "empty-discovery",
    "invalid-jwks",
    "required",
    "oidc",
    "nonce-unbound",
    "mapped",
    "logout",
    "logout-configured",
    "logout-disabled",
    "logout-invalid",
    "logout-no-return",
    "flaky",
  ]) {
    const path = `/__test/profiles/generic-discovery-${mode}/api/auth`;
    profiles.set(
      path,
      betterAuth<BetterAuthOptions>({
        ...base,
        basePath: path,
        socialProviders: {},
        plugins: [
          genericOAuth({
            config: [
              {
                providerId: "discovery",
                ...(mode === "static-params"
                  ? {
                      authorizationUrlParams: {
                        audience: "static-audience",
                        scope: "configured-scope",
                        prompt: "consent",
                      },
                    }
                  : {}),
                disableIdTokenNonceBinding: mode === "nonce-unbound",
                ...(mode === "response-type" ? { responseType: "token" } : {}),
                clientId: "discovery-client",
                clientSecret: "discovery-secret",
                discoveryUrl: mode === "empty-discovery" ? "" : `${transport.url}metadata/${mode}`,
                discoveryHeaders: { "x-discovery": "configured-header" },
                ...(["override", "fallback", "invalid-issuer"].includes(mode)
                  ? {
                      authorizationUrl: "https://configured.example.invalid/authorize",
                      tokenUrl: `${transport.url}token/configured`,
                      userInfoUrl: `${transport.url}user/configured`,
                    }
                  : {}),
                disableProviderLogout: !mode.startsWith("logout") || mode === "logout-disabled",
                ...(mode.startsWith("logout") && mode !== "logout-no-return"
                  ? { postLogoutRedirectURI: "/signed-out" }
                  : {}),
                ...(mode === "logout-configured"
                  ? {
                      endSessionEndpoint:
                        "https://configured.example.invalid/logout?keep=1&id_token_hint=old&id_token_hint=duplicate",
                    }
                  : {}),
                ...(mode === "logout-invalid" ? { endSessionEndpoint: "http://[bad" } : {}),
                requireIdTokenVerification: mode === "required",
                ...(mode.startsWith("expiry-") || mode.startsWith("custom-token")
                  ? {
                      accessTokenExpiresIn:
                        mode === "expiry-zero" ? 0 : mode === "expiry-negative" ? -60 : 17,
                    }
                  : {}),
                ...(mode.startsWith("custom-token")
                  ? {
                      getToken: async (data: {
                        code: string;
                        redirectURI: string;
                        codeVerifier?: string;
                      }) => {
                        await Promise.resolve();
                        receipts.push({ kind: "custom-token", ...data });
                        if (mode === "custom-token-error") {
                          throw new Error("custom token callback denied");
                        }
                        return {
                          accessToken: "custom-access",
                          refreshToken: "custom-refresh",
                          scopes: ["custom-scope"],
                        };
                      },
                    }
                  : {}),
                scopes: ["profile"],
                tokenUrlParams: { resource: "discovery-resource" },
                refreshTokenParams: { resource: "refresh-resource" },
                authorizationHeaders: { "x-grant": "configured-grant" },
                ...(["oidc", "nonce-unbound"].includes(mode)
                  ? {
                      getUserInfo: async () => {
                        receipts.push({ path: "/custom" });
                        return control.profile;
                      },
                    }
                  : {}),
                ...(mode === "mapped"
                  ? {
                      // Deliberately supply a forbidden mapped ID to prove original account authority.
                      mapProfileToUser: async () =>
                        ({ id: "mapped-id", name: "Mapped Name" }) as { name: string },
                    }
                  : {}),
              },
              ...(mode === "logout"
                ? ["invalid", "backup"].map((providerId) => ({
                    providerId,
                    clientId: "discovery-client",
                    clientSecret: "discovery-secret",
                    authorizationUrl: "https://unused.example.invalid/authorize",
                    tokenUrl: `${transport.url}token/configured`,
                    endSessionEndpoint:
                      providerId === "invalid"
                        ? "http://[bad"
                        : "https://backup.example.invalid/logout",
                    postLogoutRedirectURI: "/signed-out",
                  }))
                : []),
            ],
          }),
        ],
      }),
    );
  }
  const credentials = { clientId: "preset-client", clientSecret: "preset-secret" };
  const presets: Parameters<typeof genericOAuth>[0]["config"] = [
    auth0({ ...credentials, domain: "tenant.example.invalid" }),
    gumroad(credentials),
    hubspot(credentials),
    keycloak({ ...credentials, issuer: "https://issuer.example.invalid/realm" }),
    line(credentials),
    line({ ...credentials, providerId: "line-no-pkce", pkce: false }),
    microsoftEntraId({ ...credentials, tenantId: "abcdef00-0123-4567-8901-abcdef012345" }),
    okta({ ...credentials, issuer: "https://issuer.example.invalid/oauth2/default" }),
    patreon(credentials),
    slack(credentials),
    yandex(credentials),
  ];
  for (const preset of presets) {
    if (preset.discoveryUrl) preset.discoveryUrl = `${transport.url}metadata/preset`;
    if (
      [
        "gumroad",
        "hubspot",
        "line",
        "line-no-pkce",
        "microsoft-entra-id",
        "patreon",
        "slack",
        "yandex",
      ].includes(preset.providerId)
    ) {
      preset.tokenUrl = `${transport.url}token/${preset.providerId}`;
    }
  }
  const presetPath = "/__test/profiles/generic-oauth-presets/api/auth";
  profiles.set(
    presetPath,
    betterAuth({
      ...base,
      basePath: presetPath,
      plugins: [genericOAuth({ config: presets })],
    }),
  );
  return {
    profiles,
    reset() {
      control = {};
      for (let i = receipts.length - 1; i >= 0; i--) {
        if ((receipts[i] as any).path !== "/metadata") receipts.splice(i, 1);
      }
    },
    async handle(request: Request) {
      const url = new URL(request.url);
      const p = url.pathname;
      if (p === "/__test/generic-discovery/entra-tenants" && request.method === "POST") {
        const tenants = (await request.json()) as (string | null)[];
        return Response.json(
          tenants.map((tenantId) => {
            try {
              const preset = microsoftEntraId({
                clientId: "entra-client",
                clientSecret: "entra-fixture-secret",
                tenantId: tenantId as string,
              });
              return {
                authorizationUrl: preset.authorizationUrl,
                tokenUrl: preset.tokenUrl,
                discoveryUrl: preset.discoveryUrl,
                requireIdTokenVerification: preset.requireIdTokenVerification,
              };
            } catch (error) {
              if (!(error instanceof Error)) throw error;
              return { error: error.message };
            }
          }),
        );
      }
      if (p === "/__test/generic-discovery/control" && request.method === "POST") {
        control = await request.json();
        return Response.json({ status: true });
      }
      if (p === "/__test/generic-discovery/receipts") {
        const mode = url.searchParams.get("metadata");
        return Response.json(
          receipts.filter((value) => {
            const row = value as { path?: string; mode?: string };
            return mode === null ? row.path !== "/metadata" : row.mode === mode;
          }),
        );
      }
      return null;
    },
  };
}
