import { createHash } from "node:crypto";

import { createAuthClient } from "better-auth/client";
import { ORGANIZATION_ERROR_CODES, organizationClient } from "better-auth/client/plugins";
import { parseSetCookieHeader, setCookieToHeader } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import { pinnedServerApi } from "../../../support/assurance/upstream-server-api";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath, type FixtureProfile } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const path = "packages/better-auth/src/plugins/organization/organization.test.ts";
const digest = "7c1d173e360fe618cc25600640deece73b4a85a8e0ba3b8f35e7e29b05967f0a";
const lifecycle = await selectedPinnedTests(path, digest, "organization", [
  "create organization",
  "should check if organization slug is available",
  "should prevent creating organization with empty slug",
  "should prevent creating organization with empty name",
  "should create organization directly in the server without cookie",
  "should allow listing organizations",
  "should allow updating organization",
  "should prevent updating organization to duplicate slug",
  "should allow updating organization metadata",
  "should prevent updating organization to empty slug",
  "should prevent updating organization to empty name",
  "should allow activating organization and set session",
  "should allow activating organization by slug",
  "should create invitation with multiple roles",
  "should not allow inviting a user twice regardless of email casing",
  "should allow accepting invitation when user signs up with different email casing",
  "should validate permissions",
  "should return BAD_REQUEST when non-member tries to delete organization",
]);
const invitationSuites = [
  {
    profile: "org-invite-reinvite",
    suite: "cancel pending invitations on re-invite",
    titles: [
      "should cancel pending invitations on re-invite",
      "should cancel pending invitation and create a new one when re-inviting without resend",
    ],
  },
  {
    profile: "org-invite-life",
    suite: "re-invite without cancelPendingInvitationsOnReInvite still throws",
    titles: ["should still throw USER_IS_ALREADY_INVITED when option is disabled"],
  },
  {
    profile: "org-invite-life",
    suite: "resend invitation should reuse existing",
    titles: ["should reuse existing invitation when resend is true"],
  },
] as const;
const teams = await selectedPinnedTests(
  "packages/better-auth/src/plugins/organization/team.test.ts",
  "9c8cfe98bf89eb6970e08f3eb667a49695a273b0e40fbe0615188cf443b520ae",
  "team",
  [
    "should create an organization and a team",
    "should invite member to team",
    "should add team to the member's list of teams",
    "should be able to list team members in the current active team",
    "should get full organization",
    "should get all teams",
    "should update a team",
    "should remove a team",
    "should update a team with explicit organizationId in data",
  ],
);

async function setup(ctx: ScenarioContext, profile?: FixtureProfile) {
  const actor = ctx.actor("pinned-organization", profile);
  const client = createAuthClient({
    baseURL: `${ctx.baseURL}${profile ? authProfilePath(profile) : "/api/auth"}`,
    plugins: [organizationClient({ teams: { enabled: true } })],
    fetchOptions: {
      customFetchImpl: (input, init) => actor.fetch(input, { ...init, credentials: "omit" }),
    },
  });
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  expect((await client.signUp.email(testUser)).error).toBeNull();
  const verified = new Set<string>();
  const signInWithUser = async (email: string, password: string) => {
    if (profile === undefined && !verified.has(email)) {
      expect((await client.sendVerificationEmail({ email })).error).toBeNull();
      const { token } = z
        .object({ token: z.string() })
        .parse(await ctx.readVerificationEmail({ email }));
      expect((await client.verifyEmail({ query: { token } })).error).toBeNull();
      verified.add(email);
    }
    const headers = new Headers();
    const signedIn = await client.signIn.email({
      email,
      password,
      fetchOptions: {
        onSuccess({ response }) {
          const cookie = parseSetCookieHeader(response.headers.get("set-cookie") ?? "").get(
            "better-auth.session_token",
          );
          expect(cookie).toBeDefined();
          headers.set("cookie", `better-auth.session_token=${cookie!.value}`);
        },
      },
    });
    expect(signedIn.error).toBeNull();
    return { headers, res: signedIn.data, user: signedIn.data!.user };
  };
  const signInWithTestUser = () => signInWithUser(testUser.email, testUser.password);
  const { headers, user } = await signInWithTestUser();
  return {
    client,
    expect,
    headers,
    user,
    signInWithTestUser,
    signInWithUser,
    cookieSetter: setCookieToHeader,
    ORGANIZATION_ERROR_CODES,
  };
}

compatScenario("pinned organization lifecycle assertions use the published client", async (ctx) => {
  const bindings = await setup(ctx);
  const createdOrganization = await bindings.client.organization.create({
    name: "test",
    slug: "test",
    metadata: { test: "test" },
    fetchOptions: { headers: bindings.headers },
  });
  expect(createdOrganization.error).toBeNull();
  const direct = pinnedServerApi(ctx);
  const createdOrganization2 = await direct("createOrganization", {
    body: { name: "test2", slug: "test2", userId: bindings.user.id },
  });
  const organization2Id = z.object({ id: z.string() }).parse(createdOrganization2).id;
  let serial = 0;
  const crypto = {
    randomUUID() {
      const hex = createHash("sha256")
        .update(ctx.uniqueToken(`upstream-org-${++serial}`))
        .digest("hex");
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
    },
  };
  await replayPinnedTests(lifecycle, {
    ...bindings,
    createdOrganization,
    createdOrganization2,
    organizationId: createdOrganization.data!.id,
    organization2Id,
    crypto,
  });
});

for (const { profile, suite, titles } of invitationSuites) {
  const cases = await selectedPinnedTests(path, digest, suite, titles);
  for (const test of cases) {
    compatScenario(`pinned organization invitations: ${test.name}`, async (ctx) => {
      const bindings = await setup(ctx, profile);
      const org = await bindings.client.organization.create(
        { name: "test", slug: "test" },
        { headers: bindings.headers },
      );
      expect(org.error).toBeNull();
      await replayPinnedTests([test], { ...bindings, org });
    });
  }
}

compatScenario("pinned organization team assertions use the published client", async (ctx) => {
  const bindings = await setup(ctx, "org-teams");
  const invitedUser = { email: "invited@email.com", password: "password", name: "Invited User" };
  const signUpHeaders = new Headers();
  const signUpRes = await bindings.client.signUp.email(invitedUser, {
    onSuccess: bindings.cookieSetter(signUpHeaders),
  });
  expect(signUpRes.error).toBeNull();
  await replayPinnedTests(
    teams,
    {
      ...bindings,
      invitedUser,
      signUpHeaders,
      signUpRes,
      organizationId: undefined,
      teamId: undefined,
      secondTeamId: undefined,
    },
    ["organizationId", "teamId", "secondTeamId"],
  );
});
