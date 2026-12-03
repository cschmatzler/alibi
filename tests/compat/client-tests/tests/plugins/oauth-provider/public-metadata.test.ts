import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const pinned = await selectedPinnedTests(
  "packages/oauth-provider/src/metadata.test.ts",
  "e9eeb4a9b89a5ff3b655ef9a51a34fbe411325a9b5e2736754a659bbc662cb81",
  ["oauth metadata"],
  [
    "should serve authorization server metadata at the issuer-appended well-known URL",
    "should serve authorization server metadata at the RFC 8414 path-insertion URL",
    "should advertise dynamic client registration from direct OAuth metadata when enabled",
    "should serve OIDC metadata at the direct issuer well-known URL",
    "should restrict direct metadata requests to GET and HEAD",
    "should only skip trailing slashes when configured",
  ],
);

const oauthPath = "/.well-known/oauth-authorization-server";
const oidcPath = "/.well-known/openid-configuration";
const mount = "/api/auth";
const cacheControl = "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400";
const modeHeader = "x-test-oauth-discovery-mode";

for (const test of pinned) {
  compatScenario(test.name, async (ctx) => {
    const observations: unknown[] = [];
    await test.run({
      expect,
      authServerBaseUrl: ctx.baseURL,
      baseURL: ctx.baseURL + mount,
      createTestInstance: async (options?: {
        advanced?: { skipTrailingSlashes: boolean };
        oauthProviderConfig?: { allowDynamicClientRegistration: boolean };
      }) => {
        const mode = options?.advanced?.skipTrailingSlashes
          ? "trailing"
          : options?.oauthProviderConfig?.allowDynamicClientRegistration
            ? "oauth-registration"
            : "default";
        return {
          async customFetchImpl(url: string, init?: RequestInit) {
            const response = await ctx.actor().fetch(url, {
              ...init,
              headers: { [modeHeader]: mode },
            });
            const headers = ["allow", "cache-control", "content-type"].map((name) =>
              response.headers.get(name),
            );
            if (response.status === 200)
              expect(headers).toEqual([null, cacheControl, "application/json"]);
            if (response.status === 405) {
              expect(headers).toEqual(["GET, HEAD", null, null]);
              expect(await response.clone().text()).toBe("");
            }
            const text = await response.clone().text();
            if (response.status === 200 && init?.method === "GET") expect(text).not.toBe("");
            observations.push({
              status: response.status,
              headers,
              body: text && response.ok ? JSON.parse(text) : text,
            });
            return response;
          },
        };
      },
    });
    return ctx.snapshot(observations);
  });
}

compatScenario(
  "Public discovery applies issuer and scope policy across all aliases",
  async (ctx) => {
    const base = ctx.baseURL + mount;
    const observe = async (mode: string, path: string, method: string, status: number) => {
      const response = await ctx.actor().fetch(ctx.baseURL + path, {
        method,
        headers: { [modeHeader]: mode },
      });
      expect(response.status, `${mode} ${method} ${path}`).toBe(status);
      expect(response.headers.get("cache-control")).toBe(status === 200 ? cacheControl : null);
      expect(response.headers.get("allow")).toBe(status === 405 ? "GET, HEAD" : null);
      if (status === 200) expect(response.headers.get("content-type")).toBe("application/json");
      const body = await response.text();
      if (status === 200 && method === "GET") {
        expect(body).not.toBe("");
        return JSON.parse(body);
      }
      expect(body).toBe("");
    };

    const root = await observe("root-issuer", oauthPath, "GET", 200);
    expect(root.issuer).toBe(ctx.baseURL);
    expect(root.authorization_endpoint).toBe(`${base}/oauth2/authorize`);
    expect(await observe("root-issuer", oidcPath, "GET", 200)).toEqual(root);
    await observe("root-issuer", oauthPath + mount, "GET", 404);
    await observe("root-issuer", mount + oidcPath, "GET", 404);

    const configured = await observe("configured", oauthPath + "/tenant", "GET", 200);
    expect(configured.issuer).toBe("http://issuer.fixture.test/tenant");
    expect(configured.jwks_uri).toBe("https://keys.fixture.test/jwks");
    expect(await observe("configured", "/tenant" + oauthPath, "GET", 200)).toEqual(configured);
    await observe("configured", "/tenant" + oidcPath, "GET", 404);
    await observe("configured", mount + oauthPath, "GET", 404);

    const defaultDocument = await observe("default", oauthPath + mount + "?ignored=1", "GET", 200);
    expect(defaultDocument.issuer).toBe(base);
    expect(await observe("default", mount + oidcPath, "GET", 200)).toEqual(defaultDocument);
    await observe("default", oauthPath, "GET", 404);

    const disabled = await observe("disabled", mount + oidcPath, "GET", 200);
    expect(disabled.issuer).toBe(base);
    expect(disabled.id_token_signing_alg_values_supported).toEqual(["HS256"]);
    expect(disabled.jwks_uri).toBeUndefined();
    await observe("disabled", "/tenant" + oidcPath, "GET", 404);
    await observe("oauth", mount + oidcPath, "HEAD", 404);
    await observe("oauth", mount + oidcPath, "PATCH", 404);
    await observe("default", mount + oidcPath, "HEAD", 200);
    await observe("default", mount + oidcPath, "OPTIONS", 405);
    await observe("default", oauthPath + mount + "///", "GET", 404);
    expect(await observe("trailing", oauthPath + mount + "///", "GET", 200)).toEqual(
      await observe("trailing", mount + oidcPath + "/", "GET", 200),
    );
    await observe("trailing", mount + oauthPath + "/", "HEAD", 200);

    return ctx.snapshot({ root, configured, defaultDocument, disabled });
  },
  undefined,
  undefined,
  {
    oracle: {
      unroutedRequests:
        "The scenario checks empty 404s for paths outside the configured issuer and for OpenID discovery without the openid scope.",
    },
  },
);

compatScenario("Public OpenID discovery returns the complete issuer document", async (ctx) => {
  const base = ctx.baseURL + mount;
  const response = await ctx.actor().fetch(base + oidcPath, {
    headers: { [modeHeader]: "default" },
  });
  expect(response.status).toBe(200);
  const methods = ["client_secret_basic", "client_secret_post", "private_key_jwt"];
  const signing = [
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
  ];
  const body = await response.json();
  assertExactJsonModelPayload(response, body, {
    scopes_supported: ["openid", "profile", "email", "offline_access"],
    issuer: base,
    authorization_endpoint: `${base}/oauth2/authorize`,
    token_endpoint: `${base}/oauth2/token`,
    jwks_uri: `${base}/jwks`,
    introspection_endpoint: `${base}/oauth2/introspect`,
    revocation_endpoint: `${base}/oauth2/revoke`,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "client_credentials", "refresh_token"],
    token_endpoint_auth_methods_supported: methods,
    token_endpoint_auth_signing_alg_values_supported: signing,
    introspection_endpoint_auth_methods_supported: methods,
    introspection_endpoint_auth_signing_alg_values_supported: signing,
    revocation_endpoint_auth_methods_supported: methods,
    revocation_endpoint_auth_signing_alg_values_supported: signing,
    code_challenge_methods_supported: ["S256"],
    authorization_response_iss_parameter_supported: true,
    dpop_signing_alg_values_supported: ["EdDSA", "ES256", "ES512", "PS256", "RS256"],
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "sid",
      "scope",
      "azp",
      "name",
      "picture",
      "given_name",
      "family_name",
      "email",
      "email_verified",
    ],
    claims_parameter_supported: true,
    userinfo_endpoint: `${base}/oauth2/userinfo`,
    subject_types_supported: ["public"],
    acr_values_supported: ["0"],
    id_token_signing_alg_values_supported: ["EdDSA"],
    end_session_endpoint: `${base}/oauth2/end-session`,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    prompt_values_supported: ["login", "consent", "create", "select_account", "none"],
  });
  return ctx.snapshot(body);
});
