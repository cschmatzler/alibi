import { Cookie } from "tough-cookie";
import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "Default OIDC authentication rechecks the provider after the token exchange",
  async (ctx) => {
    const control = (input: Record<string, unknown>) =>
      ctx.actor().fetch(`${ctx.baseURL}/__test/server-api/sso`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(input),
        redirect: "manual",
      });
    const cookies = (response: Response) =>
      response.headers
        .getSetCookie()
        .filter((raw) => Boolean(Cookie.parse(raw)?.value))
        .map((raw) => raw.split(";")[0])
        .join("; ");
    const email = ctx.uniqueEmail("provider-race-employee");
    const idp = (await (await control({ action: "idp", email })).json()) as { base: string };
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("provider-race-owner"),
        name: "Owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const headers = { cookie: cookies(owner) };
    const providerId = "callback-race-provider";
    const created = await control({
      headers,
      body: {
        providerId,
        issuer: idp.base,
        domain: "example.test",
        oidcConfig: {
          clientId: "enterprise-client",
          clientSecret: "stored-secret",
          pkce: true,
          skipDiscovery: true,
          scopes: ["openid", "email"],
          authorizationEndpoint: `${idp.base}/authorize`,
          tokenEndpoint: `${idp.base}/token`,
          userInfoEndpoint: `${idp.base}/userinfo`,
          jwksEndpoint: `${idp.base}/jwks`,
        },
      },
    });
    expect(created.status).toBe(200);
    const start = async () => {
      const started = await control({
        action: "sign-in",
        body: {
          providerId,
          callbackURL: `${ctx.baseURL}/complete`,
          errorCallbackURL: `${ctx.baseURL}/failed`,
        },
      });
      expect(started.status).toBe(200);
      const { url } = (await started.json()) as { url: string };
      const grant = await fetch(url, { redirect: "manual" });
      expect(grant.status).toBe(302);
      const query = Object.fromEntries(new URL(grant.headers.get("location")!).searchParams);
      return {
        action: "callback",
        params: { providerId },
        query,
        headers: { cookie: cookies(started) },
      };
    };

    const input = await start();
    await control({ action: "idp-pause-token", paused: true });
    const completion = control(input);
    try {
      await expect
        .poll(
          async () =>
            (
              (await (
                await control({
                  action: "idp-exchanges",
                  code: input.query.code,
                })
              ).json()) as unknown[]
            ).length,
        )
        .toBe(1);
      const update = await control({
        action: "update",
        headers,
        body: { providerId, domain: "updated.example.test" },
      });
      expect(update.status).toBe(200);
    } finally {
      await control({ action: "idp-pause-token", paused: false });
    }
    const rejected = await completion;
    expect(rejected.status).toBe(302);
    const location = new URL(rejected.headers.get("location")!);
    expect(location.pathname).toBe("/failed");
    expect(location.searchParams.get("error")).toBe("SSO_PROVIDER_CHANGED");
    expect(location.searchParams.get("error_description")).toBe(
      "SSO provider changed while account linking was in progress",
    );
    expect(await (await control({ action: "user-row", email })).json()).toBe(null);
    expect(
      await (
        await control({ action: "account-row", providerId, accountId: "employee-subject" })
      ).json(),
    ).toBe(null);

    const fresh = await control(await start());
    expect(fresh.status).toBe(302);
    expect(fresh.headers.get("location")).toBe(`${ctx.baseURL}/complete`);
    const session = await control({ action: "session", headers: { cookie: cookies(fresh) } });
    expect(((await session.json()) as { user: { email: string } }).user.email).toBe(email);
    return { staleError: location.searchParams.get("error"), freshStatus: fresh.status };
  },
);
