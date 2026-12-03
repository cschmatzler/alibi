import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";
import { privateEndpointError, privateEndpointURLs } from "./private-endpoint-input";

compatScenario(
  "SSO checks stored server endpoints before issuing authorization state",
  async (ctx) => {
    const actor = ctx.actor();
    const control = (input: Record<string, unknown>) =>
      actor.fetch(`${ctx.baseURL}/__test/server-api/sso`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
        redirect: "manual",
      });
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("sso-runtime-endpoint"),
        name: "Provider owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const cookie = owner.headers
      .getSetCookie()
      .map((raw) => raw.split(";")[0])
      .join("; ");
    const peer = await control({ action: "idp" });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const providerId = "runtime-endpoints";
    const oidcConfig = {
      issuer: base,
      clientId: "enterprise-client",
      clientSecret: "stored-secret",
      authorizationEndpoint: `${base}/authorize`,
      tokenEndpoint: `${base}/token`,
      userInfoEndpoint: `${base}/userinfo`,
      jwksEndpoint: `${base}/jwks`,
      pkce: true,
    };
    const registered = await control({
      headers: { cookie },
      body: { providerId, issuer: base, domain: "enterprise.test", oidcConfig },
    });
    expect(registered.status).toBe(200);
    const seed = async (replacements: Partial<typeof oidcConfig>) => {
      const config = { ...oidcConfig, ...replacements };
      const response = await control({
        action: "seed-oidc-config",
        providerId,
        oidcConfig: config,
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toBe(true);
      return config;
    };
    const signIn = () =>
      control({ action: "sign-in", body: { providerId, callbackURL: `${ctx.baseURL}/complete` } });
    const count = async () => {
      const response = await control({ action: "auth-state-count" });
      expect(response.status).toBe(200);
      return (await response.json()) as number;
    };
    const initialCount = await count();
    const expectRejected = async (replacements: Partial<typeof oidcConfig>, error: object) => {
      const config = await seed(replacements);
      const response = await signIn();
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual(error);
      expect(response.headers.getSetCookie()).toEqual([]);
      expect(await count()).toBe(initialCount);
      const row = await control({ action: "row", providerId });
      expect(row.status).toBe(200);
      expect(JSON.parse((await row.json()).oidcConfig)).toEqual(config);
    };

    for (const field of ["tokenEndpoint", "userInfoEndpoint", "jwksEndpoint"] as const) {
      for (const value of privateEndpointURLs) {
        await expectRejected({ [field]: value }, privateEndpointError(field, value));
      }
      await expectRejected(
        { [field]: "invalid-url" },
        {
          code: "discovery_invalid_url",
          message: `Invalid OIDC endpoint URL: The url "${field}" must be valid: invalid-url`,
        },
      );
    }
    const [privateToken, privateUserInfo] = privateEndpointURLs;
    await expectRejected(
      { tokenEndpoint: privateToken!, userInfoEndpoint: privateUserInfo! },
      privateEndpointError("tokenEndpoint", privateToken!),
    );
    await expectRejected(
      { userInfoEndpoint: privateUserInfo!, jwksEndpoint: privateToken! },
      privateEndpointError("userInfoEndpoint", privateUserInfo!),
    );

    const authorizationEndpoint = "https://192.0.2.1/authorize";
    await seed({ authorizationEndpoint, userInfoEndpoint: "" });
    const started = await signIn();
    expect(started.status).toBe(200);
    const redirect = new URL((await started.json()).url);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(authorizationEndpoint);
    expect(redirect.searchParams.get("state")).toBeTruthy();
    expect(await count()).toBe(initialCount + 1);
  },
);
