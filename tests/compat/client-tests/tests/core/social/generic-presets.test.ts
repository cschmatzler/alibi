import { createHash } from "node:crypto";

import { SignJWT } from "jose";
import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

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
