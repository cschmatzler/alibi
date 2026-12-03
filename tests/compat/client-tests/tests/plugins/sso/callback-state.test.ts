import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

for (const mode of ["default", "shared"] as const) {
  compatScenario(`SSO ${mode} callback preserves state on pre-admission failures`, async (ctx) => {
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
    const providerId = `sso-state-${mode}`;
    const owner = await control({
      action: "signup",
      body: {
        email: ctx.uniqueEmail(providerId),
        name: "Provider owner",
        password: "password123",
      },
    });
    expect(owner.status).toBe(200);
    const peer = await control({ action: "idp" });
    expect(peer.status).toBe(200);
    const { base } = (await peer.json()) as { base: string };
    const registered = await control({
      headers: { cookie: cookies(owner) },
      body: {
        providerId,
        issuer: base,
        domain: "enterprise.test",
        oidcConfig: { clientId: "enterprise-client", clientSecret: "stored-secret" },
      },
    });
    expect(registered.status).toBe(200);
    const failureURL = `${ctx.baseURL}/failed?existing=1`;
    const defaultFailureURL = `${ctx.baseURL}/api/auth/error`;
    const start = async (explicit: boolean) => {
      const response = await control({
        action: "sign-in",
        body: {
          providerId,
          callbackURL: `${ctx.baseURL}/completion`,
          ...(explicit ? { errorCallbackURL: failureURL } : {}),
        },
      });
      expect(response.status).toBe(200);
      const state = new URL((await response.json()).url).searchParams.get("state")!;
      expect(state).toBeTruthy();
      return { state, identifier: `auth-state:${state}`, cookie: cookies(response) };
    };
    const proof = async (identifier: string) => {
      const response = await control({ action: "proof", identifier });
      expect(response.status).toBe(200);
      return (await response.json()) as { value: string } | null;
    };
    const setProof = async (identifier: string, value: string) => {
      const response = await control({ action: "set-proof-value", identifier, value });
      expect(response.status).toBe(200);
      expect(await response.json()).toBe(true);
    };
    const callback = (state: string, cookie: string) =>
      control({
        action: mode === "shared" ? "shared-callback" : "callback",
        params: { providerId },
        query: { state, error: "access_denied", error_description: "consent refused" },
        headers: { cookie },
      });
    const expectRedirect = (response: Response, target: string, code: string, clear: boolean) => {
      const expected = new URL(target);
      expected.searchParams.set("error", code);
      if (code === "access_denied")
        expected.searchParams.set("error_description", "consent refused");
      expect(response.status).toBe(302);
      expect(response.headers.get("location")).toBe(expected.toString());
      const setCookies = response.headers.getSetCookie();
      if (clear) {
        expect(setCookies).toHaveLength(1);
        expect(setCookies[0]).toMatch(/^better-auth\.state=;.*Max-Age=0/);
      } else {
        expect(setCookies).toEqual([]);
      }
    };

    for (const explicit of [false, true]) {
      const target = explicit ? failureURL : defaultFailureURL;
      const request = await start(explicit);
      const original = (await proof(request.identifier))!.value;
      const state = JSON.parse(original);
      expectRedirect(await callback(request.state, ""), target, "state_mismatch", false);
      expect((await proof(request.identifier))!.value).toBe(original);

      const mismatched = JSON.stringify({ ...state, oauthState: "other-state" });
      await setProof(request.identifier, mismatched);
      expectRedirect(
        await callback(request.state, request.cookie),
        target,
        "state_mismatch",
        false,
      );
      expect((await proof(request.identifier))!.value).toBe(mismatched);

      const malformed = "{";
      await setProof(request.identifier, malformed);
      expectRedirect(
        await callback(request.state, request.cookie),
        defaultFailureURL,
        "internal_server_error",
        false,
      );
      expect((await proof(request.identifier))!.value).toBe(malformed);

      await setProof(request.identifier, original);
      expectRedirect(await callback(request.state, request.cookie), target, "access_denied", true);
      expect(await proof(request.identifier)).toBeNull();
      expectRedirect(
        await callback(request.state, request.cookie),
        defaultFailureURL,
        "state_mismatch",
        false,
      );

      const expired = await start(explicit);
      const expiredState = JSON.parse((await proof(expired.identifier))!.value);
      await setProof(expired.identifier, JSON.stringify({ ...expiredState, expiresAt: 1 }));
      expectRedirect(await callback(expired.state, expired.cookie), target, "state_mismatch", true);
      expect(await proof(expired.identifier)).toBeNull();
    }
    const exchanges = await control({ action: "idp-exchanges" });
    expect(exchanges.status).toBe(200);
    expect(await exchanges.json()).toEqual([]);
  });
}
