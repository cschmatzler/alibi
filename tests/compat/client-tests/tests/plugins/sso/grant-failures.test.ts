import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";
import { createTracingFetch, type TraceEntry } from "../../../support/trace";

const redirects = ["tokenEndpoint", "userInfoEndpoint", "jwksEndpoint"].flatMap((field) =>
  [301, 302, 303, 304, 307, 308].map((status) => ({
    field,
    path: `redirect/${status}`,
    describe: (url: string) =>
      `The ${field} (${url}) returned an HTTP ${status} redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.`,
  })),
);

const providerErrors = [
  ["tokenEndpoint", "nested-description", "Nested description"],
  ["tokenEndpoint", "outer-description", "Outer description"],
  ["tokenEndpoint", "nested-message", "Nested message"],
  ["tokenEndpoint", "status", "Service Unavailable"],
  ["tokenEndpoint", "empty", "Token endpoint returned an empty response"],
  ["userInfoEndpoint", "userinfo-message", "Profile access refused"],
  ["userInfoEndpoint", "status", "Service Unavailable"],
  ["userInfoEndpoint", "empty", "userinfo_response_not_found"],
].map(([field, kind, description]) => ({
  field: field!,
  path: `failure/${kind}`,
  describe: () => description!,
}));

for (const [title, cases] of [
  ["SSO refuses redirects from server-side OIDC endpoints", redirects],
  ["SSO preserves token and UserInfo endpoint failure details", providerErrors],
] as const) {
  compatScenario(title, async (ctx) => {
    const request = (input: Record<string, unknown>) => ({
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(input),
      redirect: "manual" as const,
    });
    const control = (input: Record<string, unknown>) =>
      ctx.actor().fetch("/__test/server-api/sso", request(input));
    const cookies = (response: Response) =>
      response.headers
        .getSetCookie()
        .map((raw) => raw.split(";")[0])
        .join("; ");
    const email = ctx.uniqueEmail("oidc-redirect-employee");
    const peer = await control({ action: "idp", idTokenCase: "valid", email });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const ownerCookies = new Map<string, string>();
    for (const { field, path, describe } of cases) {
      let cookie = ownerCookies.get(field);
      if (cookie === undefined) {
        const owner = await control({
          action: "signup",
          body: {
            email: ctx.uniqueEmail(`oidc-owner-${field.toLowerCase()}`),
            name: "SSO owner",
            password: "password123",
          },
        });
        expect(owner.status).toBe(200);
        cookie = cookies(owner);
        ownerCookies.set(field, cookie);
      }
      const providerId = `oidc-${field.toLowerCase()}-${path.replace("/", "-")}`;
      const endpoint = `${base}/${path}`;
      const registered = await control({
        headers: { cookie },
        body: {
          providerId,
          issuer: base,
          domain: "enterprise.test",
          oidcConfig: {
            clientId: "enterprise-client",
            clientSecret: "stored-secret",
            [field]: endpoint,
          },
        },
      });
      expect(registered.status).toBe(200);
      const started = await control({
        action: "sign-in",
        body: {
          providerId,
          callbackURL: `${ctx.baseURL}/complete`,
          errorCallbackURL: `${ctx.baseURL}/failed`,
        },
      });
      expect(started.status).toBe(200);
      const grant = await fetch((await started.json()).url, { redirect: "manual" });
      expect(grant.status).toBe(302);
      const query = Object.fromEntries(new URL(grant.headers.get("location")!).searchParams);
      const traces: TraceEntry[] = [];
      const callback = await createTracingFetch(
        ctx.baseURL,
        "oidc-redirect",
        traces,
      )(
        "/__test/server-api/sso",
        request({
          action: "callback",
          params: { providerId },
          query,
          headers: { cookie: cookies(started) },
        }),
      );
      expect(callback.status).toBe(302);
      const location = new URL(callback.headers.get("location")!);
      expect(`${location.origin}${location.pathname}`).toBe(`${ctx.baseURL}/failed`);
      const description = describe(endpoint);
      expect([...location.searchParams]).toEqual([
        ["error", "invalid_provider"],
        ["error_description", description],
      ]);
      for (const trace of traces) {
        const observed = new URL(trace.responseHeaders.location!);
        expect(observed.searchParams.get("error_description")).toBe(description);
        observed.searchParams.set(
          "error_description",
          description.replace(base, "https://idp.fixture.invalid"),
        );
        trace.responseHeaders.location = observed.toString();
      }
      ctx.recordTransport(traces);
      const account = await control({
        action: "account-row",
        providerId,
        accountId: "employee-subject",
      });
      expect(account.status).toBe(200);
      expect(await account.json()).toBeNull();
      const session = await control({ action: "session", headers: { cookie: cookies(callback) } });
      expect(session.status).toBe(200);
      expect(await session.json()).toBeNull();
    }
  });
}
