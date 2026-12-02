import { readFileSync } from "node:fs";

import { importPKCS8, SignJWT } from "jose";
import { expect } from "vitest";

import { TS_BASE_URL } from "../../../support/config";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const profile = "generic-oauth-presets";
const profileControl = "/__test/generic-preset-transport";
const grantControl = "/__test/generic-discovery/control";

type Account = {
  id: string;
  userId: string;
  providerId: string;
  accountId: string;
  accessToken: string | null;
  refreshToken: string;
};
type Receipt = { path: string; body: [string, string][] };

const profiles = {
  gumroad: (subject: string, email: string) => ({
    success: true,
    user: { user_id: subject, name: "Gumroad Refresh Owner", email },
  }),
  hubspot: (subject: string, email: string) => ({ user_id: subject, user: email }),
  line: (subject: string, email: string) => ({ sub: subject, name: "LINE Refresh Owner", email }),
  patreon: (subject: string, email: string) => ({
    data: { id: subject, attributes: { full_name: "Patreon Refresh Owner", email } },
  }),
  slack: (subject: string, email: string) => ({ sub: subject, name: "Slack Refresh Owner", email }),
  yandex: (subject: string, email: string) => ({
    id: subject,
    real_name: "Yandex Refresh Owner",
    emails: [email],
  }),
} as const;

const discoveryPresets = ["auth0", "keycloak", "okta"] as const;
const entraPreset = "microsoft-entra-id";
type FixedPreset = keyof typeof profiles;
type Preset = FixedPreset | (typeof discoveryPresets)[number] | typeof entraPreset;

function hasFixedProfile(provider: Preset): provider is FixedPreset {
  return Object.hasOwn(profiles, provider);
}

const scenarios: ReadonlyArray<readonly [string, readonly Preset[]]> = [
  [
    "generic HubSpot and Slack refresh grants preserve account ownership and token rotation",
    ["hubspot", "slack"],
  ],
  ...(["gumroad", "line", "patreon", "yandex", ...discoveryPresets, entraPreset] as const).map(
    (provider) =>
      [
        `generic ${provider} refresh grants rotate, retain, and reject provider tokens`,
        [provider],
      ] as const,
  ),
];

for (const [name, providers] of scenarios) {
  compatScenario(name, async (ctx) => {
    const configuration = await fetch(`${ctx.baseURL}${profileControl}/config`);
    expect([200, 404]).toContain(configuration.status);
    await configuration.arrayBuffer();
    const profileOrigin = configuration.ok ? ctx.baseURL : TS_BASE_URL;
    const configureGrant = async (json: unknown) => {
      expect((await ctx.rawRequest({ path: grantControl, method: "POST", json })).status).toBe(200);
    };
    const state = async () => {
      const response = await ctx.rawRequest({ path: "/__test/social-provider/state" });
      expect(response.status).toBe(200);
      return response.body as { users: unknown[]; accounts: Account[]; sessions: unknown[] };
    };
    const results = [];
    for (const provider of providers) {
      const actor = ctx.actor(`refresh-${provider}`, profile);
      const email = ctx.uniqueEmail(`refresh-${provider}`);
      const subject = ctx.uniqueToken(`refresh-${provider}`);
      const fixed = hasFixedProfile(provider);
      const entra = provider === entraPreset;
      if (fixed) {
        const configured = await fetch(`${profileOrigin}${profileControl}/control`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ provider, value: profiles[provider](subject, email) }),
        });
        expect(configured.status).toBe(200);
        await configured.arrayBuffer();
      }
      const originalRefresh = `fixture-refresh-${provider}`;
      const start = await actor.client.$fetch<{ url: string }>("/sign-in/social", {
        method: "POST",
        body: { provider, callbackURL: "/refresh-success", disableRedirect: true },
      });
      expect(start.error).toBeNull();
      const authorization = new URL(start.data!.url);
      const access = entra ? null : "fixture-access";
      const nonce = authorization.searchParams.get("nonce");
      let idToken: string | undefined;
      if (entra) {
        expect(nonce).toBeTruthy();
        const privateKey = await importPKCS8(
          readFileSync("../../../tests/fixtures/one-tap/private-key.pem", "utf8"),
          "RS256",
        );
        idToken = await new SignJWT({ oid: subject, email, email_verified: true, nonce })
          .setProtectedHeader({ alg: "RS256", kid: "one-tap-local-rs256" })
          .setIssuer("https://issuer.example.invalid")
          .setAudience("preset-client")
          .setSubject(ctx.uniqueToken("entra-subject"))
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(privateKey);
      }
      await configureGrant({
        ...(!fixed &&
          !entra && {
            profile: { id: subject, sub: subject, email, name: "Discovered Refresh Owner" },
          }),
        tokenResponse: {
          ...(idToken ? { id_token: idToken } : { access_token: access }),
          refresh_token: originalRefresh,
          token_type: "Bearer",
          scope: "identity email",
        },
      });
      const query = new URLSearchParams({
        code: "fixture-code",
        state: authorization.searchParams.get("state")!,
      });
      const callback = await actor.fetch(
        `${ctx.baseURL}${authProfilePath(profile)}/callback/${provider}?${query}`,
        { redirect: "manual" },
      );
      expect(callback.status).toBe(302);
      expect(callback.headers.get("location")).toBe("/refresh-success");
      const session = await actor.client.getSession();
      expect(session.error).toBeNull();
      expect(session.data?.user.email).toBe(email);
      const before = await state();
      const account = before.accounts.find(({ userId }) => userId === session.data?.user.id);
      expect(account).toMatchObject({
        providerId: provider,
        accountId: subject,
        accessToken: access,
        refreshToken: originalRefresh,
      });
      const refresh = () => actor.client.refreshToken({ accountId: account!.id });
      const replacement = `fixture-rotated-${provider}`;
      await configureGrant({
        tokenResponse: {
          access_token: "rotated-access",
          refresh_token: replacement,
          token_type: "Bearer",
          scope: "updated",
        },
      });
      const rotated = await refresh();
      expect(rotated.error).toBeNull();
      expect(rotated.data).toMatchObject({
        accessToken: "rotated-access",
        refreshToken: replacement,
      });
      await configureGrant({
        tokenResponse: { access_token: "next-access", token_type: "Bearer", scope: "next" },
      });
      const retained = await refresh();
      expect(retained.error).toBeNull();
      expect(retained.data).not.toHaveProperty("accessTokenExpiresAt");
      if (idToken) {
        expect(rotated.data?.idToken).toBe(idToken);
        expect(retained.data?.idToken).toBe(idToken);
      }
      const after = await state();
      expect(after.users).toEqual(before.users);
      expect(after.sessions).toEqual(before.sessions);
      expect(after.accounts.find(({ id }) => id === account!.id)).toMatchObject({
        accessToken: "next-access",
        refreshToken: replacement,
      });
      expect(after.accounts.filter(({ id }) => id !== account!.id)).toEqual(
        before.accounts.filter(({ id }) => id !== account!.id),
      );
      await configureGrant({
        tokenStatus: 400,
        tokenResponse: { error: "invalid_grant", error_description: "replacement refused" },
      });
      const refused = await refresh();
      expect(refused.error).not.toBeNull();
      expect(await state()).toEqual(after);
      const observed = await ctx.rawRequest({ path: "/__test/generic-discovery/receipts" });
      expect(observed.status).toBe(200);
      const forms = (observed.body as Receipt[])
        .filter(({ path }) => path === `/token/${fixed || entra ? provider : "discovered"}`)
        .map(({ body }) => Object.fromEntries(body));
      expect(forms).toHaveLength(4);
      expect(forms[0]).toMatchObject({ grant_type: "authorization_code", code: "fixture-code" });
      expect(forms.slice(1)).toEqual(
        [originalRefresh, replacement, replacement].map((refresh_token) => ({
          grant_type: "refresh_token",
          refresh_token,
          client_id: "preset-client",
          client_secret: "preset-secret",
        })),
      );
      results.push({
        provider,
        ...(idToken ? { nonce } : {}),
        refusal: refused.error?.code,
        update: ctx.snapshot(retained.data),
      });
    }
    return results;
  });
}
