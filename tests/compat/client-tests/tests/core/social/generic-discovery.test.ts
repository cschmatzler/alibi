import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { importPKCS8, SignJWT } from "jose";
import { expect } from "vitest";

import { writeArtifact } from "../../../../support/files.ts";
import { hashLabel } from "../../../../support/files.ts";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

type State = {
  users: Record<string, any>[];
  accounts: Record<string, any>[];
  sessions: Record<string, any>[];
};
type Receipt = {
  path: string;
  authorization?: string | null;
  grantHeader?: string | null;
  body?: [string, string][];
  raw?: string;
};
async function state(ctx: ScenarioContext): Promise<State> {
  return (await ctx.rawRequest({ path: "/__test/social-provider/state" })).body as State;
}
async function control(ctx: ScenarioContext, value: unknown) {
  expect(
    (
      await ctx.rawRequest({
        path: "/__test/generic-discovery/control",
        method: "POST",
        json: value,
      })
    ).status,
  ).toBe(200);
}
async function receipts(ctx: ScenarioContext): Promise<Receipt[]> {
  return (await ctx.rawRequest({ path: "/__test/generic-discovery/receipts" })).body as Receipt[];
}
async function evidence(
  ctx: ScenarioContext,
  name: string,
  result: unknown,
  rawStateRows?: unknown,
) {
  const rows = await receipts(ctx);
  if (process.env.DISCOVERY_EVIDENCE_DIR) {
    await writeArtifact(
      `${process.env.DISCOVERY_EVIDENCE_DIR}/${hashLabel(ctx.baseURL + name)}.json`,
      JSON.stringify({ name, baseURL: ctx.baseURL, result, receipts: rows, rawStateRows }, null, 2),
    );
  }
  return result;
}
async function metadataReceipts(ctx: ScenarioContext, mode: string) {
  return (
    await ctx.rawRequest({
      path: `/__test/generic-discovery/receipts?metadata=${encodeURIComponent(mode)}`,
    })
  ).body as Receipt[];
}
async function metadataFetches(ctx: ScenarioContext, mode: string) {
  return (await metadataReceipts(ctx, mode)).length;
}
function observed(rows: Receipt[]) {
  return rows.map(({ raw: _, body, ...row }) => ({
    ...row,
    ...(body
      ? {
          body: Object.fromEntries(
            body.map(([k, v]) => [k, k === "code_verifier" ? { token: v, length: v.length } : v]),
          ),
        }
      : {}),
  }));
}
for (const mode of [
  "success",
  "override",
  "fallback",
  "invalid-issuer",
  "zero-issuer",
  "mapped",
] as const) {
  const name = `generic discovery ${mode} resolves real grants and retains account ownership`;
  compatScenario(
    name,
    async (ctx) => {
      const fixture = `generic-discovery-${mode}` as const;
      const actor = ctx.actor("owner", fixture);
      const foreign = ctx.actor("foreign", fixture);
      expect(
        (
          await foreign.client.signUp.email({
            email: ctx.uniqueEmail("foreign"),
            password: "Password123!",
            name: "Foreign",
          })
        ).error,
      ).toBeNull();
      const before = await state(ctx);
      const profile = {
        id: ctx.uniqueToken("subject"),
        email: ctx.uniqueEmail("discovery"),
        email_verified: true,
        name: "Discovery Name",
        picture: "https://image.example.invalid/profile",
        image: "https://ignored.example.invalid/profile",
      };
      await control(ctx, { profile });
      const start = await actor.client.signIn.social({
        provider: "discovery",
        callbackURL: "/dashboard",
        scopes: ["requested"],
      });
      await evidence(ctx, name + " start", { before, start: ctx.snapshot(start) });
      expect(start.error).toBeNull();
      const url = new URL(start.data!.url!);
      const kind = ["override", "fallback", "invalid-issuer"].includes(mode)
        ? "configured"
        : "discovered";
      expect(url.origin).toBe(`https://${kind}.example.invalid`);
      expect(url.pathname).toBe("/authorize");
      expect(url.searchParams.get("scope")).toBe("requested profile");
      expect(url.searchParams.has("nonce")).toBe(false);
      const callbackURL =
        ctx.baseURL +
        authProfilePath(fixture) +
        `/callback/discovery?code=discovery-code&state=${encodeURIComponent(url.searchParams.get("state")!)}`;
      const callback = await actor.fetch(callbackURL, { redirect: "manual" });
      expect(callback.headers.get("location")).toBe("/dashboard");
      const after = await state(ctx);
      for (const table of ["users", "accounts", "sessions"] as const) {
        expect(after[table]).toHaveLength(before[table].length + 1);
      }
      const account = after.accounts.find((a) => a.providerId === "discovery")!;
      expect(account.accountId).toBe(profile.id);
      expect(after.users.find((u) => u.id === account.userId)).toMatchObject({
        email: profile.email,
        name: mode === "mapped" ? "Mapped Name" : "Discovery Name",
        emailVerified: true,
        image: "https://image.example.invalid/profile",
      });
      expect(account).toMatchObject({
        accessToken: "discovery-access",
        refreshToken: "discovery-refresh",
        scope: "profile",
      });
      const metadata = await metadataReceipts(ctx, mode);
      expect(metadata).toHaveLength(1);
      expect(metadata[0]).toMatchObject({ header: "configured-header" });
      const grant = (await receipts(ctx)).find((r) => r.path.startsWith("/token"))!;
      const form = Object.fromEntries(grant.body!);
      expect(grant.path).toBe(`/token/${kind}`);
      expect(grant).toMatchObject({ grantHeader: "configured-grant" });
      expect(form.resource).toBe("discovery-resource");
      expect(form.code).toBe("discovery-code");
      expect(form.client_secret).toBe("discovery-secret");
      expect(createHash("sha256").update(form.code_verifier!).digest("base64url")).toBe(
        url.searchParams.get("code_challenge")!,
      );
      expect((await receipts(ctx)).find((r) => r.path.startsWith("/user"))).toMatchObject({
        path: `/user/${kind}`,
        authorization: "Bearer discovery-access",
      });
      const replay = await actor.fetch(callbackURL, { redirect: "manual" });
      expect(new URL(replay.headers.get("location")!, ctx.baseURL).searchParams.get("error")).toBe(
        "state_mismatch",
      );
      expect(await state(ctx)).toEqual(after);
      const denied = await foreign.client.refreshToken({ accountId: String(account.id) });
      expect(denied.error).not.toBeNull();
      expect(await state(ctx)).toEqual(after);
      await control(ctx, {
        profile,
        tokenResponse: {
          access_token: "rotated-access",
          refresh_token: "rotated-refresh",
          token_type: "Bearer",
          expires_in: 1800,
          scope: "profile",
        },
      });
      const refresh = await actor.client.refreshToken({ accountId: String(account.id) });
      expect(refresh.error).toBeNull();
      const rotated = await state(ctx);
      expect(rotated.users).toEqual(after.users);
      expect(rotated.sessions).toEqual(after.sessions);
      expect(rotated.accounts.find((a) => a.id === account.id)).toMatchObject({
        accessToken: "rotated-access",
        refreshToken: "rotated-refresh",
      });
      const refreshGrant = (await receipts(ctx)).filter((r) => r.path.startsWith("/token"))[1]!;
      // Better Auth #12401 sends authorizationHeaders on refresh as well.
      expect(refreshGrant.grantHeader).toBe("configured-grant");
      expect(Object.fromEntries(refreshGrant.body!)).toMatchObject({
        grant_type: "refresh_token",
        refresh_token: "discovery-refresh",
        resource: "refresh-resource",
      });
      expect((await actor.client.signOut()).error).toBeNull();
      const logout = await state(ctx);
      expect(logout.users).toEqual(rotated.users);
      expect(logout.accounts).toEqual(rotated.accounts);
      expect(logout.sessions).toEqual(before.sessions);
      return evidence(ctx, name, {
        start: ctx.snapshot(start),
        before,
        after,
        rotated,
        logout,
        denied: ctx.snapshot(denied),
        refresh: ctx.snapshot(refresh),
        receipts: observed(await receipts(ctx)),
      });
    },
    ["POST /sign-in/social", "GET /callback/{}", "POST /refresh-token", "POST /sign-out"],
  );
}
for (const mode of [
  "failed",
  "invalid-jwks",
  "numeric-issuer",
  "object-issuer",
  "required",
] as const) {
  const name = `generic discovery ${mode} skips unusable provider without writes`;
  compatScenario(
    name,
    async (ctx) => {
      const before = await state(ctx);
      const discoveries = await metadataFetches(ctx, mode);
      const actor = ctx.actor("owner", `generic-discovery-${mode}`);
      const start = await actor.client.signIn.social({
        provider: "discovery",
        callbackURL: "/dashboard",
      });
      expect(start.error?.code).toBe("PROVIDER_NOT_FOUND");
      expect(await state(ctx)).toEqual(before);
      expect(await receipts(ctx)).toHaveLength(0);
      // A provider skipped at startup retries discovery when a request names it.
      expect(await metadataFetches(ctx, mode)).toBe(discoveries + 1);
      return evidence(ctx, name, { before, after: await state(ctx), start: ctx.snapshot(start) });
    },
    ["POST /sign-in/social"],
  );
}
compatScenario("generic OAuth treats an empty discovery URL as an omitted URL", async (ctx) => {
  const actor = ctx.actor("owner", "generic-discovery-empty-discovery");
  const before = await state(ctx);
  const signIn = await actor.client.signIn.social({
    provider: "discovery",
    callbackURL: "/dashboard",
  });
  expect(signIn.error).toMatchObject({
    code: "INVALID_OAUTH_CONFIGURATION",
    message: "Invalid OAuth configuration",
  });
  expect(await metadataFetches(ctx, "empty-discovery")).toBe(0);
  expect(await receipts(ctx)).toHaveLength(0);
  expect(await state(ctx)).toEqual(before);
  return ctx.snapshot(signIn);
});
compatScenario(
  "generic discovery retries a provider skipped at startup until discovery recovers",
  async (ctx) => {
    const before = await state(ctx);
    const profile = "generic-discovery-flaky";
    const actor = ctx.actor("owner", profile);
    const signIn = () =>
      actor.client.signIn.social({ provider: "discovery", callbackURL: "/dashboard" });
    const discoveries = await metadataFetches(ctx, "flaky");
    const down = await signIn();
    expect(down.error?.code).toBe("PROVIDER_NOT_FOUND");
    const callback = await actor.fetch(
      ctx.baseURL + authProfilePath(profile) + "/callback/discovery?code=early&state=early",
      { redirect: "manual" },
    );
    expect(callback.status).toBe(302);
    expect(new URL(callback.headers.get("location")!, ctx.baseURL).searchParams.get("error")).toBe(
      "state_mismatch",
    );
    expect(await metadataFetches(ctx, "flaky")).toBe(discoveries + 2);
    await control(ctx, { discoveryUp: true });
    const recovered = await signIn();
    expect(recovered.error).toBeNull();
    expect(new URL(recovered.data!.url!).origin + new URL(recovered.data!.url!).pathname).toBe(
      "https://discovered.example.invalid/authorize",
    );
    const again = await signIn();
    expect(again.error).toBeNull();
    expect(await metadataFetches(ctx, "flaky")).toBe(discoveries + 3);
    expect(await state(ctx)).toEqual(before);
    return evidence(ctx, "generic discovery retry", {
      down: ctx.snapshot(down),
      callback: { status: callback.status, location: callback.headers.get("location") },
      recovered: new URL(recovered.data!.url!).searchParams.get("client_id"),
    });
  },
  ["POST /sign-in/social", "GET /callback/{}"],
);
for (const failure of ["token", "userinfo"] as const) {
  const name = `generic discovery ${failure} failure cannot persist account or session`;
  compatScenario(
    name,
    async (ctx) => {
      const before = await state(ctx);
      const actor = ctx.actor("owner", "generic-discovery-success");
      await control(ctx, failure === "token" ? { tokenStatus: 503 } : { userStatus: 503 });
      const start = await actor.client.signIn.social({
        provider: "discovery",
        callbackURL: "/dashboard",
      });
      expect(start.error).toBeNull();
      const url = new URL(start.data!.url!);
      const response = await actor.fetch(
        ctx.baseURL +
          authProfilePath("generic-discovery-success") +
          `/callback/discovery?code=discovery-code&state=${encodeURIComponent(url.searchParams.get("state")!)}`,
        { redirect: "manual" },
      );
      expect(
        new URL(response.headers.get("location")!, ctx.baseURL).searchParams.get("error"),
      ).toBe(failure === "token" ? "invalid_code" : "unable_to_get_user_info");
      expect(await state(ctx)).toEqual(before);
      return evidence(ctx, name, {
        before,
        after: await state(ctx),
        status: response.status,
        location: response.headers.get("location"),
        receipts: observed(await receipts(ctx)),
      });
    },
    ["POST /sign-in/social", "GET /callback/{}"],
  );
}
for (const variant of [
  "valid",
  "issuer",
  "audience",
  "nonce",
  "signature",
  "algorithm",
  "expired",
] as const) {
  const name = `generic discovery oidc ${variant} uses discovered verification before profile admission`;
  compatScenario(
    name,
    async (ctx) => {
      const actor = ctx.actor("owner", "generic-discovery-oidc");
      const before = await state(ctx);
      const start = await actor.client.signIn.social({
        provider: "discovery",
        callbackURL: "/dashboard",
        additionalData: { idTokenNonce: "attacker-nonce" },
      });
      expect(start.error).toBeNull();
      const url = new URL(start.data!.url!);
      expect(url.searchParams.get("scope")).toBe("openid profile");
      const nonce = url.searchParams.get("nonce")!;
      expect(nonce).toBeTruthy();
      expect(nonce).not.toBe("attacker-nonce");
      const stateRows = (await ctx.readVerificationState({
        identifier: `auth-state:${url.searchParams.get("state")!}`,
      })) as { value: string }[];
      expect(stateRows).toHaveLength(1);
      const payload = JSON.parse(stateRows[0]!.value);
      expect(payload.idTokenNonce).toBe(nonce);

      const key = await importPKCS8(
        readFileSync(
          `../../../tests/fixtures/one-tap/${variant === "signature" ? "wrong-private-key.pem" : "private-key.pem"}`,
          "utf8",
        ),
        variant === "algorithm" ? "RS384" : "RS256",
      );
      const subject = ctx.uniqueToken("oidc-subject");
      const email = ctx.uniqueEmail("oidc");
      const issuedAt = Math.floor(Date.now() / 1000);
      const token = await new SignJWT({
        sub: subject,
        email,
        name: "OIDC Name",
        email_verified: true,
        nonce: variant === "nonce" ? "wrong" : nonce,
      })
        .setProtectedHeader({
          alg: variant === "algorithm" ? "RS384" : "RS256",
          kid: "one-tap-local-rs256",
        })
        .setIssuer(
          variant === "issuer" ? "https://wrong.example.invalid" : "https://issuer.example.invalid",
        )
        .setAudience(variant === "audience" ? "wrong-client" : "discovery-client")
        .setIssuedAt(issuedAt)
        .setExpirationTime(issuedAt + (variant === "expired" ? -60 : 3600))
        .sign(key);
      await control(ctx, {
        profile: { id: "custom-id", sub: subject, email, name: "OIDC Name", emailVerified: true },
        tokenResponse: {
          access_token: "oidc-access",
          refresh_token: "oidc-refresh",
          token_type: "Bearer",
          expires_in: 3600,
          id_token: token,
          scope: "openid profile",
        },
      });
      const response = await actor.fetch(
        ctx.baseURL +
          authProfilePath("generic-discovery-oidc") +
          `/callback/discovery?code=discovery-code&state=${encodeURIComponent(url.searchParams.get("state")!)}`,
        { redirect: "manual" },
      );
      const after = await state(ctx);
      if (variant === "valid") {
        expect(response.headers.get("location")).toBe("/dashboard");
        expect(after.accounts).toHaveLength(before.accounts.length + 1);
        expect(after.accounts.find((a) => a.providerId === "discovery")).toMatchObject({
          accountId: subject,
        });
        expect(after.users[0]).toMatchObject({ email, name: "OIDC Name" });
      } else {
        expect(
          new URL(response.headers.get("location")!, ctx.baseURL).searchParams.get("error"),
        ).toBe("unable_to_get_user_info");
        expect(after).toEqual(before);
      }
      expect((await receipts(ctx)).some((r) => r.path.startsWith("/user"))).toBe(false);
      expect((await receipts(ctx)).filter((r) => r.path === "/custom")).toHaveLength(
        variant === "valid" ? 1 : 0,
      );
      return evidence(
        ctx,
        name,
        {
          start: ctx.snapshot(start),
          stateBinding: { idTokenNonce: payload.idTokenNonce },
          before,
          after,
          status: response.status,
          location: response.headers.get("location"),
          receipts: observed(await receipts(ctx)),
        },
        stateRows,
      );
    },
    ["POST /sign-in/social", "GET /callback/{}"],
  );
}
