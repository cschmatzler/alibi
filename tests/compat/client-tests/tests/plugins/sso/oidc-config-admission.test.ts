import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "SSO validates OIDC registration and update fields in declaration order",
  async (ctx) => {
    const actor = ctx.actor();
    const control = (input: Record<string, unknown>) =>
      actor.fetch("/__test/server-api/sso", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
      });
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("sso-oidc-schema"),
        name: "SSO owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const headers = {
      cookie: owner.headers
        .getSetCookie()
        .map((raw) => raw.split(";")[0])
        .join("; "),
    };
    const issuer = "https://idp.example.com";
    const providerId = "oidc-config-schema";
    const config = {
      clientId: "enterprise-client",
      clientSecret: "stored-secret",
      skipDiscovery: true,
      authorizationEndpoint: `${issuer}/authorize`,
      tokenEndpoint: `${issuer}/token`,
      jwksEndpoint: `${issuer}/jwks`,
      tokenEndpointAuthentication: "client_secret_post",
      privateKeyId: "key-id",
      privateKeyAlgorithm: "RS256",
      pkce: false,
    };
    const register = (id: string, oidcConfig: unknown) =>
      control({ headers, body: { providerId: id, issuer, domain: "enterprise.test", oidcConfig } });
    const row = async (id: string) => {
      const response = await control({ action: "row", providerId: id });
      expect(response.status).toBe(200);
      return response.json();
    };
    const created = await register(providerId, config);
    expect(created.status).toBe(200);
    const original = await row(providerId);
    expect(JSON.parse(original.oidcConfig)).toMatchObject({
      tokenEndpointAuthentication: "client_secret_post",
      privateKeyId: "key-id",
      privateKeyAlgorithm: "RS256",
      pkce: false,
    });
    const invalidMethod =
      'Invalid option: expected one of "client_secret_post"|"client_secret_basic"|"private_key_jwt"';
    const errors = [
      ["authorizationEndpoint", "Invalid URL"],
      ["tokenEndpoint", "Invalid input: expected string, received number"],
      ["userInfoEndpoint", "Invalid URL"],
      ["tokenEndpointAuthentication", invalidMethod],
      ["privateKeyId", "Invalid input: expected string, received number"],
      ["privateKeyAlgorithm", "Invalid input: expected string, received boolean"],
      ["jwksEndpoint", "Invalid URL"],
      ["discoveryEndpoint", "Invalid URL"],
      ["skipDiscovery", "Invalid input: expected boolean, received string"],
      ["scopes.1", "Invalid input: expected string, received boolean"],
      ["pkce", "Invalid input: expected boolean, received number"],
      ["overrideUserInfo", "Invalid input: expected boolean, received string"],
      ["mapping.name", "Invalid input: expected string, received null"],
    ].map(([field, issue]) => `[body.oidcConfig.${field}] ${issue}`);
    const invalidFields = {
      mapping: { name: null },
      overrideUserInfo: "yes",
      pkce: 0,
      scopes: ["openid", false],
      skipDiscovery: "yes",
      discoveryEndpoint: "/discovery",
      jwksEndpoint: "/jwks",
      privateKeyAlgorithm: false,
      privateKeyId: 7,
      tokenEndpointAuthentication: "none",
      userInfoEndpoint: "/userinfo",
      tokenEndpoint: 7,
      authorizationEndpoint: "/authorize",
    };
    for (const [index, [registrationConfig, patch, message]] of [
      [null, null, "[body.oidcConfig] Invalid input: expected object, received null"],
      [[], [], "[body.oidcConfig] Invalid input: expected object, received array"],
      [
        { ...config, tokenEndpointAuthentication: null },
        { tokenEndpointAuthentication: null },
        `[body.oidcConfig.tokenEndpointAuthentication] ${invalidMethod}`,
      ],
      [{ ...config, ...invalidFields }, invalidFields, errors.join("; ")],
    ].entries()) {
      const id = `oidc-config-invalid-${index}`;
      const rejected = await register(id, registrationConfig);
      expect(rejected.status).toBe(400);
      expect(await rejected.json()).toEqual({ code: "VALIDATION_ERROR", message });
      expect(await row(id)).toBeNull();
      const refused = await control({
        action: "update",
        headers,
        body: { providerId, oidcConfig: patch },
      });
      expect(refused.status).toBe(400);
      expect(await refused.json()).toEqual({ code: "VALIDATION_ERROR", message });
      expect(await row(providerId)).toEqual(original);
    }

    const update = (patch: Record<string, unknown>) =>
      control({ action: "update", headers, body: { providerId, ...patch } });
    const domainOnly = await update({ domain: "updated.example" });
    expect(domainOnly.status).toBe(200);
    expect((await domainOnly.json()).oidcConfig.pkce).toBe(false);
    for (const [oidcConfig, pkce] of [
      [{ scopes: ["email"] }, true],
      [{ pkce: false }, false],
      [{}, true],
    ] as const) {
      const changed = await update({ oidcConfig });
      expect(changed.status).toBe(200);
      expect((await changed.json()).oidcConfig.pkce).toBe(pkce);
      expect(JSON.parse((await row(providerId)).oidcConfig).pkce).toBe(pkce);
    }
  },
);
