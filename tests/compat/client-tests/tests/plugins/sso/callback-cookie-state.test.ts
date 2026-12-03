import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "SSO classifies encrypted OIDC state and preserves the authenticated cookie flow",
  async (ctx) => {
    const control = (input: Record<string, unknown>) =>
      ctx.actor().fetch("/__test/server-api/sso", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...input, mode: "oidc-cookie" }),
        redirect: "manual",
      });
    const employee = ctx.uniqueEmail("sso-cookie-employee");
    const providerId = "sso-cookie-state";
    const peer = await control({ action: "idp", email: employee });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("sso-cookie-owner"),
        name: "SSO owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const cookiePairs = (response: Response) =>
      response.headers
        .getSetCookie()
        .map((raw) => raw.split(";")[0])
        .join("; ");
    const created = await control({
      headers: { cookie: cookiePairs(owner) },
      body: {
        providerId,
        issuer: base,
        domain: "enterprise.test",
        oidcConfig: { clientId: "enterprise-client", clientSecret: "stored-secret" },
      },
    });
    expect(created.status).toBe(200);
    const start = () =>
      control({
        action: "sign-in",
        body: {
          providerId,
          callbackURL: `${ctx.baseURL}/complete`,
          errorCallbackURL: `${ctx.baseURL}/error-for-provider`,
        },
      });
    const first = await start();
    const second = await start();
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    const authorization = new URL((await first.json()).url);
    const firstState = authorization.searchParams.get("state")!;
    const secondState = new URL((await second.json()).url).searchParams.get("state");
    expect(firstState).toBeTruthy();
    expect(secondState).toBeTruthy();
    expect(firstState).not.toBe(secondState);
    const signedState = cookiePairs(first);
    expect(signedState).toMatch(/^better-auth\.oauth_state=.+/);
    expect(first.headers.getSetCookie()[0]).toContain("Max-Age=600");
    for (const state of [firstState, secondState]) {
      const proof = await control({ action: "proof", identifier: `auth-state:${state}` });
      expect(proof.status).toBe(200);
      expect(await proof.json()).toBeNull();
    }
    for (const [cookie, error, destination] of [
      ["", "state_mismatch", "/api/auth/error"],
      ["better-auth.oauth_state=invalid", "state_invalid", "/api/auth/error"],
      [cookiePairs(second), "state_mismatch", "/error-for-provider"],
    ]) {
      const refused = await control({
        action: "callback",
        params: { providerId },
        query: { state: firstState, error: "access_denied" },
        headers: { cookie },
      });
      expect(refused.status).toBe(302);
      expect(refused.headers.get("location")).toBe(`${ctx.baseURL}${destination}?error=${error}`);
      expect(refused.headers.getSetCookie()).toEqual([]);
    }

    const grant = await fetch(authorization, { redirect: "manual" });
    expect(grant.status).toBe(302);
    const query = Object.fromEntries(new URL(grant.headers.get("location")!).searchParams);
    const completed = await control({
      action: "callback",
      params: { providerId },
      query,
      headers: { cookie: signedState },
    });
    expect(completed.status).toBe(302);
    expect(completed.headers.get("location")).toBe(`${ctx.baseURL}/complete`);
    expect(completed.headers.getSetCookie()).toContainEqual(
      expect.stringMatching(/^better-auth\.oauth_state=;.*Max-Age=0/),
    );
    const session = await control({
      action: "session",
      headers: { cookie: cookiePairs(completed) },
    });
    expect(session.status).toBe(200);
    expect((await session.json()).user.email).toBe(employee);
  },
);
