import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const grants = [
  ["grant-array", "profile,email,calendar", 90_125, 360_250],
  ["grant-spaces", "openid,email,profile", -2250, null],
  ["grant-no-scope", "", null, null],
  ["grant-id-only", "", null, null],
] as const;

for (const mode of ["default", "user-resolution"] as const) {
  compatScenario(`SSO ${mode} stores granted scopes and both token expiries`, async (ctx) => {
    const control = (input: Record<string, unknown>) =>
      ctx.actor().fetch("/__test/server-api/sso", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...input, mode }),
        redirect: "manual",
      });
    const cookies = (response: Response) =>
      response.headers
        .getSetCookie()
        .map((raw) => raw.split(";")[0])
        .join("; ");
    if (mode === "user-resolution") {
      const updated = await control({
        action: "resolution-policy",
        decision: { action: "continue" },
        clear: true,
      });
      expect(updated.status).toBe(200);
    }
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("grant-owner"),
        name: "SSO owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    for (const [idTokenCase, scope, accessLifetime, refreshLifetime] of grants) {
      const email = ctx.uniqueEmail(idTokenCase);
      const peer = await control({ action: "idp", idTokenCase, email });
      expect(peer.status).toBe(200);
      const { base } = (await peer.json()) as { base: string };
      const providerId = `sso-${idTokenCase}`;
      const registered = await control({
        headers: { cookie: cookies(owner) },
        body: {
          providerId,
          issuer: base,
          domain: "enterprise.test",
          oidcConfig: {
            clientId: "enterprise-client",
            clientSecret: "stored-secret",
            scopes: ["profile", "email", "requested-only"],
            ...(idTokenCase === "grant-id-only"
              ? {
                  skipDiscovery: true,
                  authorizationEndpoint: `${base}/authorize`,
                  tokenEndpoint: `${base}/token`,
                  jwksEndpoint: `${base}/jwks`,
                }
              : {}),
          },
        },
      });
      expect(registered.status).toBe(200);
      const started = await control({
        action: "sign-in",
        body: { providerId, callbackURL: `${ctx.baseURL}/complete` },
      });
      expect(started.status).toBe(200);
      const authorization = new URL((await started.json()).url);
      expect(authorization.searchParams.get("scope")).toBe("profile email requested-only");
      const grant = await fetch(authorization, { redirect: "manual" });
      expect(grant.status).toBe(302);
      const query = Object.fromEntries(new URL(grant.headers.get("location")!).searchParams);
      const before = Date.now();
      const completed = await control({
        action: "callback",
        params: { providerId },
        query,
        headers: { cookie: cookies(started) },
      });
      const after = Date.now();
      expect(completed.status).toBe(302);
      expect(completed.headers.get("location")).toBe(`${ctx.baseURL}/complete`);
      const session = await control({ action: "session", headers: { cookie: cookies(completed) } });
      expect(session.status).toBe(200);
      const { user } = await session.json();
      expect(user.email).toBe(email);
      const receipt = await control({
        action: "oidc-grant-account-row",
        providerId,
        accountId: "employee-subject",
      });
      expect(receipt.status).toBe(200);
      const row = await receipt.json();
      expect(row.userId).toBe(user.id);
      expect(row.scope).toBe(scope);
      expect(row.hasAccessToken).toBe(idTokenCase !== "grant-id-only");
      for (const [name, lifetime] of [
        ["accessTokenExpiresAt", accessLifetime],
        ["refreshTokenExpiresAt", refreshLifetime],
      ] as const) {
        if (lifetime === null) {
          expect(row[name]).toBeNull();
        } else {
          const expiry = Date.parse(row[name]);
          expect(expiry).toBeGreaterThanOrEqual(before + lifetime);
          expect(expiry).toBeLessThanOrEqual(after + lifetime);
        }
      }
    }
  });
}
