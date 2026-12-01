import { createHmac } from "node:crypto";

import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const prefix = "/__test/profiles/expo/api/auth";
const secret = ["compat", "test", "only", "key", "not", "real", "minimum", "32chars"].join("-");
const github = "https://github.com/login/oauth/authorize";

compatScenario(
  "Expo proxies issued OAuth state and transfers cookies to trusted native redirects",
  async (ctx) => {
    const observe = ctx.actor("expo").fetch;
    const request = (path: string, init?: RequestInit) =>
      fetch(`${ctx.baseURL}${prefix}${path}`, { ...init, redirect: "manual" });
    const post = (path: string, body: unknown) =>
      request(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    const proxy = (authorizationURL: string, oauthState?: string) => {
      const params = new URLSearchParams({ authorizationURL });
      if (oauthState !== undefined) params.set("oauthState", oauthState);
      return request(`/expo-authorization-proxy?${params}`);
    };
    const invalid = [
      "not a URL",
      `http://github.com/login/oauth/authorize?state=something`,
      `${ctx.baseURL}/api/auth/ok?state=something`,
      `${github}?state=something#`,
      github,
      "https://random-idp.test/?state=something",
      "https://expo-idp.test/authorize?state=unissued",
    ];
    const rejected = [];
    for (const target of invalid) {
      const query = new URLSearchParams({ authorizationURL: target });
      const response = await observe(`${ctx.baseURL}${prefix}/expo-authorization-proxy?${query}`);
      expect(response.status).toBe(400);
      expect(response.headers.get("location")).toBeNull();
      expect(response.headers.get("set-cookie")).toBeNull();
      const body: unknown = await response.json();
      expect(body).toMatchObject({ message: "Invalid authorizationURL" });
      rejected.push(body);
    }

    const signedIn = await post("/sign-in/social", { provider: "github" });
    expect(signedIn.status).toBe(200);
    const authorization = (await signedIn.json()) as { url: string; redirect: boolean };
    expect(authorization.redirect).toBe(true);
    const issued = new URL(authorization.url);
    const state = issued.searchParams.get("state");
    expect(state).toBeTruthy();
    expect(issued.origin + issued.pathname).toBe(github);
    const browser = await proxy(authorization.url);
    expect(browser.status).toBe(302);
    expect(browser.headers.get("location")).toBe(authorization.url);
    const cookie = browser.headers.getSetCookie();
    expect(cookie).toHaveLength(1);
    const signature = createHmac("sha256", secret).update(state!).digest("base64");
    expect(decodeURIComponent(cookie[0]!)).toContain(`better-auth.state=${state}.${signature};`);
    expect(cookie[0]).toContain("Max-Age=300");
    const raw = await proxy(authorization.url, "native-state");
    expect(raw.status).toBe(302);
    expect(raw.headers.get("set-cookie")).toMatch(
      /^better-auth\.oauth_state=native-state;.*Max-Age=600/,
    );
    const unissued = await proxy(`${github}?state=unissued`);
    expect(unissued.status).toBe(302);
    expect(unissued.headers.get("set-cookie")).toBeNull();

    const sso = "https://expo-idp.test/authorize?state=sso-state";
    expect((await post("/sign-in/sso", { url: sso })).status).toBe(200);
    const delegated = await proxy(sso);
    expect(delegated.status).toBe(302);
    expect(delegated.headers.get("location")).toBe(sso);
    expect(delegated.headers.get("set-cookie")).toBeNull();
    expect((await proxy("https://expo-idp.test/authorize?state=another-state")).status).toBe(400);
    const foreign = "https://random-idp.test/authorize?state=untrusted-sso";
    expect((await post("/sign-in/sso", { url: foreign })).status).toBe(200);
    expect((await proxy(foreign)).status).toBe(400);

    const originProbe = "/expo-origin-probe";
    const copied = await request(originProbe, { headers: { "expo-origin": "nativeapp://" } });
    const copiedBody: unknown = await copied.json();
    expect(copiedBody).toEqual({ origin: "nativeapp://" });
    const kept = await request(originProbe, {
      headers: { origin: "https://browser.test", "expo-origin": "nativeapp://" },
    });
    const keptBody: unknown = await kept.json();
    expect(keptBody).toEqual({ origin: "https://browser.test" });
    const disabled = await fetch(
      `${ctx.baseURL}${prefix.replace("/expo/", "/expo-disabled/")}${originProbe}`,
      {
        headers: { "expo-origin": "nativeapp://" },
      },
    );
    const disabledBody: unknown = await disabled.json();
    expect(disabledBody).toEqual({ origin: null });

    const destinations = [
      "nativeapp://callback/path?foo=bar&cookie=old&cookie=second",
      "nativeapp://callback/oauth-proxy-callback",
      "otherapp://callback/path",
      "https://expo-idp.test/callback",
    ];
    const transferred = [];
    for (const target of destinations) {
      const response = await request(`/callback-expo-fixture?target=${encodeURIComponent(target)}`);
      expect(response.status).toBe(302);
      const location = response.headers.get("location");
      const cookie = response.headers.get("set-cookie");
      expect(cookie).toBe("fixture-session=cookie-value; Path=/; HttpOnly");
      if (target === destinations[0]) {
        const url = new URL(location!);
        expect(url.searchParams.getAll("cookie")).toEqual([cookie]);
        expect(url.searchParams.get("foo")).toBe("bar");
      } else {
        expect(location).toBe(target);
      }
      transferred.push({ location, cookie });
    }
    return {
      rejected,
      rawCookie: raw.headers.get("set-cookie"),
      copiedBody,
      keptBody,
      disabledBody,
      transferred,
    };
  },
);
