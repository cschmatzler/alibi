import { Cookie } from "tough-cookie";
import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "SSO classifies discovery responses and persists only valid provider metadata",
  async (ctx) => {
    const actor = ctx.actor();
    const control = (input: Record<string, unknown>) =>
      actor.fetch(`${ctx.baseURL}/__test/server-api/sso`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
        redirect: "manual",
      });
    const signUp = async (label: string) => {
      const owner = await control({
        action: "signup",
        body: { email: ctx.uniqueEmail(label), name: "Owner", password: "password123" },
      });
      expect(owner.status).toBe(200);
      const cookie = owner.headers
        .getSetCookie()
        .map((raw) => Cookie.parse(raw))
        .filter((parsed) => parsed?.value)
        .map((parsed) => parsed!.cookieString())
        .join("; ");
      expect(cookie).not.toBe("");
      return cookie;
    };
    let cookie = await signUp("sso-discovery-owner");

    const peer = async (discoveryCase: string) => {
      const response = await control({ action: "idp", discoveryCase });
      expect(response.status).toBe(200);
      return ((await response.json()) as { base: string }).base;
    };
    const register = (providerId: string, issuer: string, oidc: Record<string, unknown> = {}) =>
      control({
        headers: { cookie },
        body: {
          providerId,
          issuer,
          domain: "example.test",
          oidcConfig: { clientId: "enterprise-client", clientSecret: "stored-secret", ...oidc },
        },
      });
    const row = async (providerId: string) => {
      const response = await control({ action: "row", providerId });
      expect(response.status).toBe(200);
      return response.json();
    };

    const base = await peer("valid");
    const endpoint = `${base}/.well-known/openid-configuration`;
    const fixedIssuer = "https://discovery.example.test";
    const invalid = (reason: string): [number, string, string] => [
      400,
      "discovery_invalid_json",
      `OIDC discovery returned invalid data: Discovery endpoint returned ${reason}`,
    ];
    const incomplete = (fields: string): [number, string, string] => [
      400,
      "discovery_incomplete",
      `OIDC discovery document is missing required fields: Discovery document is missing required fields: ${fields}`,
    ];
    const missingAll = incomplete("issuer, authorization_endpoint, token_endpoint, jwks_uri");
    const empty = invalid("an empty response");
    const malformed = invalid("invalid JSON");
    const failures: Record<string, [number, string, string]> = {
      timeout: [502, "discovery_timeout", "OIDC discovery timed out: Discovery request timed out"],
      "not-found": [
        400,
        "discovery_not_found",
        "OIDC discovery endpoint not found. The issuer may not support OIDC discovery, or the URL is incorrect. Discovery endpoint not found",
      ],
      unavailable: [
        502,
        "discovery_unexpected_error",
        "OIDC discovery failed: Unexpected discovery error: Service Unavailable",
      ],
      redirect: [
        400,
        "oidc_endpoint_redirect",
        `The discoveryEndpoint (${endpoint}) returned an HTTP 302 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.`,
      ],
      "no-content": empty,
      empty,
      null: empty,
      false: empty,
      zero: empty,
      "empty-string": empty,
      whitespace: malformed,
      string: malformed,
      malformed,
      "empty-array": missingAll,
      "empty-object": missingAll,
      binary: missingAll,
      missing: incomplete("jwks_uri"),
      "false-fields": incomplete("authorization_endpoint, token_endpoint, jwks_uri"),
      "numeric-issuer": [
        400,
        "issuer_mismatch",
        `OIDC issuer mismatch: Discovered issuer "7" does not match configured issuer "${fixedIssuer}"`,
      ],
    };
    for (const [mode, [status, code, message]] of Object.entries(failures)) {
      await peer(mode);
      const id = `discovery-${mode}`;
      const rejection =
        mode === "numeric-issuer"
          ? await register(id, fixedIssuer, { discoveryEndpoint: endpoint })
          : await register(id, base);
      expect(rejection.status, mode).toBe(status);
      expect(await rejection.json(), mode).toEqual({ code, message });
      expect(await row(id), mode).toBeNull();
    }

    for (const [mode, options, authMethod] of [
      ["bom", {}, "client_secret_basic"],
      ["post-auth", { discoveryEndpoint: endpoint }, "client_secret_post"],
      [
        "post-auth",
        { tokenEndpointAuthentication: "client_secret_basic", tokenEndpoint: `${base}/override` },
        "client_secret_basic",
      ],
      ["unknown-auth", {}, "client_secret_basic"],
      ["string-post-auth", {}, "client_secret_post"],
      ["string-basic-auth", {}, "client_secret_basic"],
      ["empty-auth-methods", {}, "client_secret_basic"],
      [
        "malformed-auth-methods",
        { tokenEndpointAuthentication: "client_secret_post" },
        "client_secret_post",
      ],
    ] as const) {
      await peer(mode);
      const id = `discovery-${mode}-${Object.keys(options).length}`;
      const response = await register(id, base, options);
      expect(response.status, mode).toBe(200);
      const created = await response.json();
      const config = {
        issuer: base,
        discoveryEndpoint: endpoint,
        clientId: "enterprise-client",
        clientSecret: "stored-secret",
        authorizationEndpoint: `${base}/authorize`,
        jwksEndpoint: `${base}/jwks`,
        tokenEndpoint: `${base}/${"tokenEndpoint" in options ? "override" : "token"}`,
        tokenEndpointAuthentication: authMethod,
        pkce: true,
        overrideUserInfo: false,
        ...(mode === "unknown-auth" ? {} : { userInfoEndpoint: `${base}/userinfo` }),
      };
      expect(created.oidcConfig, mode).toEqual(config);
      const stored = await row(id);
      expect(stored.id, mode).toBe(created.id);
      expect(JSON.parse(stored.oidcConfig), mode).toEqual(config);
    }

    await peer("malformed-auth-methods");
    const invalidMethods = "discovery-malformed-auth-methods";
    const rejected = await register(invalidMethods, base);
    expect(rejected.status).toBe(500);
    expect(await rejected.text()).toBe("");
    expect(await row(invalidMethods)).toBeNull();

    cookie = await signUp("sso-discovery-endpoint-owner");
    for (const [mode, userInfoEndpoint] of [
      ["userinfo-null", null],
      ["userinfo-empty", ""],
      ["userinfo-false", false],
      ["userinfo-zero", 0],
      ["userinfo-array", `${base}/userinfo`],
    ] as const) {
      await peer(mode);
      const id = `discovery-${mode}`;
      const response = await register(id, base);
      expect(response.status, mode).toBe(200);
      expect((await response.json()).oidcConfig.userInfoEndpoint, mode).toBe(userInfoEndpoint);
      expect(JSON.parse((await row(id)).oidcConfig).userInfoEndpoint, mode).toBe(userInfoEndpoint);
    }

    await peer("relative-endpoints");
    const tenantIssuer = `${base}/tenant/`;
    const relative = await register("discovery-relative-endpoints", tenantIssuer, {
      discoveryEndpoint: endpoint,
    });
    expect(relative.status).toBe(200);
    const relativeConfig = {
      issuer: tenantIssuer,
      discoveryEndpoint: endpoint,
      authorizationEndpoint: `${base}/tenant/authorize`,
      tokenEndpoint: `${base}/tenant/token`,
      jwksEndpoint: `${base}/tenant/keys`,
      userInfoEndpoint: `${base}/userinfo?format=json#profile`,
    };
    expect((await relative.json()).oidcConfig).toMatchObject(relativeConfig);
    expect(JSON.parse((await row("discovery-relative-endpoints")).oidcConfig)).toMatchObject(
      relativeConfig,
    );
    const externalIssuer = "https://wrong-issuer.example.test";
    await peer("issuer-trailing-slash");
    const mismatch = await register("discovery-trailing-mismatch", externalIssuer, {
      discoveryEndpoint: endpoint,
    });
    expect(mismatch.status).toBe(400);
    expect(await mismatch.json()).toEqual({
      code: "issuer_mismatch",
      message: `OIDC issuer mismatch: Discovered issuer "${externalIssuer}/" does not match configured issuer "${externalIssuer}"`,
    });
    expect(await row("discovery-trailing-mismatch")).toBeNull();
    await peer("issuer");
    const reverse = await register("discovery-trailing-mismatch-configured", `${externalIssuer}/`, {
      discoveryEndpoint: endpoint,
    });
    expect(reverse.status).toBe(400);
    expect(await reverse.json()).toEqual({
      code: "issuer_mismatch",
      message: `OIDC issuer mismatch: Discovered issuer "${externalIssuer}" does not match configured issuer "${externalIssuer}/"`,
    });
    expect(await row("discovery-trailing-mismatch-configured")).toBeNull();
  },
  [],
  undefined,
  {
    oracle: {
      collapsedFixtureErrors:
        "The direct registration fixture returns an empty 500 for an escaped exception from malformed discovery metadata.",
    },
  },
);
