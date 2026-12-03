import { createHash } from "node:crypto";

import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";
import { createTracingFetch, type TraceEntry } from "../../../support/trace";

compatScenario(
  "SSO restarts opt-in IdP callbacks with new provider-bound authorization",
  async (ctx) => {
    const control = async (
      input: Record<string, unknown>,
      mode = "configured",
      peerOrigin?: string,
    ) => {
      const traces: TraceEntry[] = [];
      const actor = peerOrigin
        ? createTracingFetch(ctx.baseURL, "idp-restart", traces)
        : ctx.actor().fetch;
      const response = await actor(`${ctx.baseURL}/__test/server-api/sso`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ mode, ...input }),
        redirect: "manual",
      });
      for (const trace of traces) {
        const location = trace.responseHeaders.location;
        if (location && peerOrigin && new URL(location, ctx.baseURL).origin === peerOrigin) {
          trace.responseHeaders.location = `https://idp.fixture.invalid${location.slice(peerOrigin.length)}`;
        }
      }
      ctx.recordTransport(traces);
      return response;
    };
    const cookies = (response: Response) =>
      response.headers
        .getSetCookie()
        .map((raw) => raw.split(";")[0])
        .join("; ");
    const configured = "configured-oidc-start";
    const unsolicited = "unredeemed-idp-code";
    const callback = (providerId: string, query: Record<string, string>, mode = "configured") =>
      control({ action: "callback", params: { providerId }, query }, mode);
    const assertMissingState = async (response: Response) => {
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location")!);
      expect(location.origin).toBe(ctx.baseURL);
      expect(location.searchParams.get("error")).toBe("state_not_found");
      expect(response.headers.getSetCookie()).toEqual([]);
    };

    await assertMissingState(await callback(configured, { code: "" }));
    await assertMissingState(await callback(configured, { code: unsolicited, state: "" }));
    await assertMissingState(await callback("configured-oidc", { code: unsolicited }));
    await assertMissingState(await callback("missing-oidc", { code: unsolicited }));
    await control({ action: "idp", discoveryCase: "not-found" });
    await assertMissingState(await callback(configured, { code: unsolicited }));

    const peer = await control({ action: "idp" });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail("idp-start-owner"),
        name: "Provider owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const persisted = "idp-start-shared";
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
    const provider = await control(
      {
        headers: { cookie: cookies(owner) },
        body: { providerId: persisted, issuer: base, domain: "enterprise.test", oidcConfig },
      },
      "shared",
    );
    expect(provider.status).toBe(200);
    const seeded = await control(
      {
        action: "seed-oidc-config",
        providerId: persisted,
        oidcConfig: { ...oidcConfig, allowIdpInitiated: true, scopes: ["openid", "email"] },
      },
      "shared",
    );
    expect(seeded.status).toBe(200);
    expect(await seeded.json()).toBe(true);
    await assertMissingState(
      await control({ action: "shared-callback", query: { code: unsolicited } }, "shared"),
    );

    for (const [providerId, mode] of [
      [configured, "configured"],
      [persisted, "shared"],
    ] as const) {
      const email = ctx.uniqueEmail(`idp-start-${mode}`);
      await control({ action: "idp", email }, mode);
      const response = await control(
        { action: "callback", params: { providerId }, query: { code: unsolicited } },
        mode,
        base,
      );
      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("location")!);
      expect(`${url.origin}${url.pathname}`).toBe(`${base}/authorize`);
      expect(url.searchParams.get("client_id")).toBe("enterprise-client");
      expect(url.searchParams.get("redirect_uri")).toBe(
        `${ctx.baseURL}/api/auth/sso/callback${mode === "shared" ? "" : `/${providerId}`}`,
      );
      expect(url.searchParams.get("scope")).toBe(
        mode === "shared" ? "openid email" : "openid email profile offline_access",
      );
      expect(url.searchParams.get("code")).toBeNull();
      expect(url.searchParams.get("code_challenge_method")).toBe("S256");
      const state = url.searchParams.get("state");
      expect(state).toBeTruthy();
      expect(response.headers.getSetCookie()).toHaveLength(1);
      expect(
        await (await control({ action: "idp-exchanges", code: unsolicited }, mode)).json(),
      ).toEqual([]);
      expect(await (await control({ action: "user-row", email }, mode)).json()).toBeNull();

      const proof = await control({ action: "proof", identifier: `auth-state:${state}` }, mode);
      expect(proof.status).toBe(200);
      const data = JSON.parse((await proof.json()).value);
      expect(data.serverContext.ssoProviderReference.providerId).toBe(providerId);
      expect(data.serverContext.ssoProviderReference.source.type).toBe(
        mode === "shared" ? "persisted" : "configured",
      );
      expect(data.ssoProviderId).toBeUndefined();
      expect(url.searchParams.get("code_challenge")).toBe(
        createHash("sha256").update(data.codeVerifier).digest("base64url"),
      );

      const grant = await fetch(url, { redirect: "manual" });
      expect(grant.status).toBe(302);
      const query = Object.fromEntries(new URL(grant.headers.get("location")!).searchParams);
      expect(query.code).toBeTruthy();
      expect(query.code).not.toBe(unsolicited);
      const completed = await control(
        {
          action: mode === "shared" ? "shared-callback" : "callback",
          params: { providerId },
          query,
          headers: { cookie: cookies(response) },
        },
        mode,
      );
      expect(completed.status).toBe(302);
      expect(completed.headers.get("location")).toBe(ctx.baseURL);
      const session = await control(
        { action: "session", headers: { cookie: cookies(completed) } },
        mode,
      );
      expect(session.status).toBe(200);
      expect((await session.json()).user.email).toBe(email);
      const exchange = await control({ action: "idp-exchanges", code: query.code }, mode);
      expect(await exchange.json()).toMatchObject([{ form: { code_verifier: data.codeVerifier } }]);
    }
  },
);
