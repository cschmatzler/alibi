import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { importPKCS8, SignJWT } from "jose";
import { expect } from "vitest";

import { TS_BASE_URL } from "../../../support/config";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

compatScenario(
  "generic OAuth presets use PKCE by default and honor an explicit opt-out",
  async (ctx) => {
    const profile = "generic-oauth-presets";
    const results = [];
    for (const [provider, endpoint] of [
      ["auth0", "https://discovered.example.invalid/authorize"],
      ["gumroad", "https://gumroad.com/oauth/authorize"],
      ["hubspot", "https://app.hubspot.com/oauth/authorize"],
      ["keycloak", "https://discovered.example.invalid/authorize"],
      ["line", "https://access.line.me/oauth2/v2.1/authorize"],
      ["line-no-pkce", "https://access.line.me/oauth2/v2.1/authorize"],
      [
        "microsoft-entra-id",
        "https://login.microsoftonline.com/abcdef00-0123-4567-8901-abcdef012345/oauth2/v2.0/authorize",
      ],
      ["okta", "https://discovered.example.invalid/authorize"],
      ["patreon", "https://www.patreon.com/oauth2/authorize"],
      ["slack", "https://slack.com/openid/connect/authorize"],
      ["yandex", "https://oauth.yandex.com/authorize"],
    ] as const) {
      const actor = ctx.actor(`preset-${provider}`, profile);
      const start = await actor.client.$fetch<{ url: string }>("/sign-in/social", {
        method: "POST",
        body: { provider, callbackURL: "/preset-success", disableRedirect: true },
      });
      expect(start.error).toBeNull();
      const authorization = new URL(start.data!.url);
      expect(authorization.origin + authorization.pathname).toBe(endpoint);
      const challenge = authorization.searchParams.get("code_challenge");
      const method = authorization.searchParams.get("code_challenge_method");
      if (provider === "line-no-pkce") {
        expect(challenge).toBeNull();
        expect(method).toBeNull();
      } else {
        expect(challenge).toBeTypeOf("string");
        expect(challenge).toMatch(/^[a-zA-Z0-9_-]{43}$/);
        expect(method).toBe("S256");
      }

      if (provider === "line" || provider === "line-no-pkce") {
        const email = ctx.uniqueEmail(provider);
        const idToken = await new SignJWT({
          sub: ctx.uniqueToken(provider),
          email,
          name: "Preset User",
        })
          .setProtectedHeader({ alg: "HS256" })
          .sign(Buffer.from("preset-grant-fixture-testing-key-32"));
        const control = await ctx.rawRequest({
          path: "/__test/generic-discovery/control",
          method: "POST",
          json: {
            tokenResponse: {
              access_token: "fixture-access",
              token_type: "Bearer",
              id_token: idToken,
            },
          },
        });
        expect(control.status).toBe(200);
        const query = new URLSearchParams({
          code: "fixture-code",
          state: authorization.searchParams.get("state")!,
        });
        const callback = await actor.fetch(
          `${ctx.baseURL}${authProfilePath(profile)}/callback/${provider}?${query}`,
          { redirect: "manual" },
        );
        expect(callback.status).toBe(302);
        expect(callback.headers.get("location")).toBe("/preset-success");
        expect((await actor.client.getSession()).data?.user.email).toBe(email);

        const observed = await ctx.rawRequest({ path: "/__test/generic-discovery/receipts" });
        expect(observed.status).toBe(200);
        const receipts = observed.body as { path: string; body: [string, string][] }[];
        const grants = receipts.filter(({ path }) => path === `/token/${provider}`);
        expect(grants).toHaveLength(1);
        const form = Object.fromEntries(grants[0]!.body);
        expect(form.code).toBe("fixture-code");
        if (challenge) {
          expect(form.code_verifier).toBeTypeOf("string");
          expect(createHash("sha256").update(form.code_verifier!).digest("base64url")).toBe(
            challenge,
          );
        } else {
          expect(form).not.toHaveProperty("code_verifier");
        }
      }
      results.push({ provider, endpoint, pkce: method });
    }
    return results;
  },
);

const transportPath = "/__test/generic-preset-transport";
const profileImage = "https://images.example.test/preset.png";

async function presetTransport(ctx: ScenarioContext) {
  const configured = await fetch(`${ctx.baseURL}${transportPath}/config`);
  expect([200, 404]).toContain(configured.status);
  await configured.arrayBuffer();
  const transportBase = configured.ok ? ctx.baseURL : TS_BASE_URL;
  return async (path: "control" | "receipts", input?: unknown) => {
    const response = await fetch(
      `${transportBase}${transportPath}/${path}`,
      input === undefined
        ? undefined
        : {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(input),
          },
    );
    expect(response.status).toBe(200);
    return response.json();
  };
}

compatScenario(
  "generic OAuth presets use the published provider profile endpoints",
  async (ctx) => {
    const profile = "generic-oauth-presets";
    const transport = await presetTransport(ctx);
    expect(
      (
        await ctx.rawRequest({
          path: "/__test/generic-discovery/control",
          method: "POST",
          json: { tokenResponse: { access_token: "fixture-access", token_type: "Bearer" } },
        })
      ).status,
    ).toBe(200);

    const grant = async (provider: string, label = provider) => {
      const actor = ctx.actor(`profile-${label}`, profile);
      const start = await actor.client.$fetch<{ url: string }>("/sign-in/social", {
        method: "POST",
        body: {
          provider,
          callbackURL: "/preset-success",
          errorCallbackURL: "/preset-error",
          disableRedirect: true,
        },
      });
      expect(start.error).toBeNull();
      const authorization = new URL(start.data!.url);
      const query = new URLSearchParams({
        code: "fixture-code",
        state: authorization.searchParams.get("state")!,
      });
      const response = await actor.fetch(
        `${ctx.baseURL}${authProfilePath(profile)}/callback/${provider}?${query}`,
        { redirect: "manual" },
      );
      return { actor, response };
    };
    const results = [];
    for (const provider of ["gumroad", "hubspot", "line", "patreon", "slack", "yandex"] as const) {
      const email = ctx.uniqueEmail(provider);
      const subject = ctx.uniqueToken(provider);
      const profiles = {
        gumroad: {
          value: {
            success: true,
            user: { user_id: subject, name: "Gumroad User", email, profile_url: profileImage },
          },
          name: "Gumroad User",
          image: profileImage,
          verified: false,
          host: "api.gumroad.com",
          path: "/v2/user",
          query: {},
          authorization: "Bearer fixture-access",
          contentType: null,
        },
        hubspot: {
          value: { user_id: null, signed_access_token: { userId: subject }, user: email },
          name: email,
          image: null,
          verified: false,
          host: "api.hubapi.com",
          path: "/oauth/v1/access-tokens/fixture-access",
          query: {},
          authorization: null,
          contentType: "application/json",
        },
        line: {
          value: { sub: subject, name: "LINE User", email, picture: profileImage },
          name: "LINE User",
          image: profileImage,
          verified: false,
          host: "api.line.me",
          path: "/oauth2/v2.1/userinfo",
          query: {},
          authorization: "Bearer fixture-access",
          contentType: null,
        },
        patreon: {
          value: {
            data: {
              id: subject,
              attributes: {
                full_name: "Patreon User",
                email,
                image_url: profileImage,
                is_email_verified: true,
              },
            },
          },
          name: "Patreon User",
          image: profileImage,
          verified: true,
          host: "www.patreon.com",
          path: "/api/oauth2/v2/identity",
          query: { "fields[user]": "email,full_name,image_url,is_email_verified" },
          authorization: "Bearer fixture-access",
          contentType: null,
        },
        slack: {
          value: {
            sub: subject,
            name: "Slack User",
            email,
            picture: null,
            "https://slack.com/user_image_512": profileImage,
            email_verified: "true",
          },
          name: "Slack User",
          image: profileImage,
          verified: true,
          host: "slack.com",
          path: "/api/openid.connect.userInfo",
          query: {},
          authorization: "Bearer fixture-access",
          contentType: null,
        },
        yandex: {
          value: {
            id: subject,
            real_name: "Yandex User",
            emails: [email],
            default_avatar_id: "preset-avatar",
          },
          name: "Yandex User",
          image: "https://avatars.yandex.net/get-yapic/preset-avatar/islands-200",
          verified: false,
          host: "login.yandex.ru",
          path: "/info",
          query: { format: "json" },
          authorization: "OAuth fixture-access",
          contentType: null,
        },
      };
      const { value, name, image, verified, ...receipt } = profiles[provider];
      await transport("control", { provider, value });
      const { actor, response } = await grant(provider);
      expect(response.status).toBe(302);
      expect(response.headers.get("location")).toBe("/preset-success");
      const session = await actor.client.getSession();
      expect(session.error).toBeNull();
      expect(session.data?.user).toMatchObject({ email, name, emailVerified: verified });
      expect(session.data?.user.image ?? null).toBe(image);
      const observed = await transport("receipts");
      expect(observed).toEqual([{ method: "GET", ...receipt }]);
      results.push({ provider, name, image, verified, observed });
    }

    const rejected = [];
    for (const [label, profileResponse, status] of [
      ["status-error", { provider: "slack", status: 503, value: { message: "unavailable" } }, 302],
      ["empty-profile", { provider: "slack", status: 204 }, 302],
      ["connection-error", { provider: "slack", connectionFailure: true }, 500],
      ["missing-data", { provider: "patreon", value: { data: null } }, 500],
      ["invalid-json", { provider: "patreon", text: "not json", contentType: "text/plain" }, 500],
      [
        "binary-profile",
        { provider: "patreon", text: "{}", contentType: "application/octet-stream" },
        500,
      ],
    ] as const) {
      await transport("control", profileResponse);
      const { actor, response } = await grant(profileResponse.provider, label);
      expect(response.status).toBe(status);
      const location = response.headers.get("location");
      if (status === 302) {
        const target = new URL(location!, ctx.baseURL);
        expect(target.pathname).toBe("/preset-error");
        expect(target.searchParams.get("error")).toBe("unable_to_get_user_info");
      } else {
        expect(location).toBeNull();
        await expect(response.text()).resolves.toBe("");
      }
      expect((await actor.client.getSession()).data).toBeNull();
      const receipt = await transport("receipts");
      expect(receipt).toHaveLength(1);
      expect(receipt[0]).toMatchObject({ method: "GET", authorization: "Bearer fixture-access" });
      rejected.push({ label, status });
    }
    return { results, rejected };
  },
);

compatScenario(
  "generic Entra uses a verified object ID and matches the UserInfo subject",
  async (ctx) => {
    const profile = "generic-oauth-presets";
    const provider = "microsoft-entra-id";
    const transport = await presetTransport(ctx);
    const privateKey = await importPKCS8(
      readFileSync("../../../tests/fixtures/one-tap/private-key.pem", "utf8"),
      "RS256",
    );
    const results = [];
    for (const mode of [
      "matched",
      "foreign",
      "profile-unavailable",
      "token-only",
      "invalid-object-id",
      "invalid-placeholder",
    ] as const) {
      const actor = ctx.actor(`entra-${mode}`, profile);
      const start = await actor.client.$fetch<{ url: string }>("/sign-in/social", {
        method: "POST",
        body: {
          provider,
          callbackURL: "/preset-success",
          errorCallbackURL: "/preset-error",
          disableRedirect: true,
        },
      });
      expect(start.error).toBeNull();
      const startURL = new URL(start.data!.url);
      const nonce = startURL.searchParams.get("nonce");
      expect(nonce).toBeTypeOf("string");
      const oid = ctx.uniqueToken(`object-${mode}`);
      const subject = ctx.uniqueToken(`subject-${mode}`);
      const remoteEmail = ctx.uniqueEmail(`entra-${mode}`);
      const tokenEmail = ctx.uniqueEmail(`entra-token-${mode}`);
      const idToken = await new SignJWT({
        oid: mode === "invalid-object-id" ? "   " : mode === "invalid-placeholder" ? "bad id" : oid,
        ...(mode === "token-only" ? { email: tokenEmail, email_verified: true } : {}),
        nonce,
        givenname: "Signed",
        family_name: "Name",
        picture: null,
      })
        .setProtectedHeader({ alg: "RS256", kid: "one-tap-local-rs256" })
        .setIssuer("https://issuer.example.invalid")
        .setAudience("preset-client")
        .setSubject(subject)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
      expect(
        (
          await ctx.rawRequest({
            path: "/__test/generic-discovery/control",
            method: "POST",
            json: {
              tokenResponse: {
                ...(mode === "token-only" ? {} : { access_token: "fixture-access" }),
                token_type: "Bearer",
                id_token: idToken,
              },
            },
          })
        ).status,
      ).toBe(200);
      await transport("control", {
        provider,
        status: mode === "profile-unavailable" ? 503 : 200,
        value: {
          sub: mode === "foreign" ? "foreign-subject" : subject,
          oid: "remote-object-id",
          email: remoteEmail,
          email_verified: true,
          picture: profileImage,
          name: "Remote Name",
        },
      });
      const query = new URLSearchParams({
        code: "fixture-code",
        state: startURL.searchParams.get("state")!,
      });
      const callback = await actor.fetch(
        `${ctx.baseURL}${authProfilePath(profile)}/callback/${provider}?${query}`,
        { redirect: "manual" },
      );
      const location = callback.headers.get("location");
      const user = (await actor.client.getSession()).data?.user;
      if (mode === "invalid-object-id" || mode === "invalid-placeholder") {
        expect(user).toBeUndefined();
        if (mode === "invalid-object-id") {
          expect(callback.status).toBe(302);
          expect(new URL(location!, ctx.baseURL).searchParams.get("error")).toBe(
            "unable_to_get_user_info",
          );
        } else {
          expect(callback.status).toBe(500);
          await expect(callback.text()).resolves.toBe("");
        }
        expect(await transport("receipts")).toEqual([]);
        results.push({ mode, status: callback.status, location });
        continue;
      }
      expect(callback.status).toBe(302);
      expect(location).toBe("/preset-success");
      const email =
        mode === "matched"
          ? remoteEmail
          : mode === "token-only"
            ? tokenEmail
            : `${oid}@microsoft-entra-id.placeholder.invalid`;
      expect(user).toMatchObject({
        email,
        name: "Signed Name",
        emailVerified: mode === "matched" || mode === "token-only",
      });
      expect(user?.image ?? null).toBe(mode === "matched" ? profileImage : null);
      const state = await ctx.rawRequest({ path: "/__test/social-provider/state" });
      expect(state.status).toBe(200);
      const accounts = (
        state.body as { accounts: { userId: string; accountId: string; providerId: string }[] }
      ).accounts;
      expect(accounts.find((account) => account.userId === user?.id)).toMatchObject({
        providerId: provider,
        accountId: oid,
      });
      const observed = await transport("receipts");
      expect(observed).toEqual(
        mode === "token-only"
          ? []
          : [
              {
                method: "GET",
                host: "graph.microsoft.com",
                path: "/oidc/userinfo",
                query: {},
                authorization: "Bearer fixture-access",
                contentType: null,
              },
            ],
      );
      results.push({ mode, email, observed, name: user?.name, image: user?.image ?? null });
    }
    return results;
  },
);
