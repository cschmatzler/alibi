import { createHash } from "node:crypto";

import { createAuthClient } from "better-auth/client";
import { ORGANIZATION_ERROR_CODES, organizationClient } from "better-auth/client/plugins";
import { parseSetCookieHeader, setCookieToHeader } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import {
  assertExactJsonModel,
  exactJsonResponseOptions,
} from "../../../support/assurance/exact-json";
import { pinnedServerApi } from "../../../support/assurance/upstream-server-api";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import {
  exactFixtureEmailSignIn,
  fixtureAuthResponseFetch,
} from "../../../support/fixture-auth-response";
import { authProfilePath, type FixtureProfile } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import { joinedMember, wireTimestamp } from "./helpers";
import {
  organizationResponseFetch,
  pinnedOrganizationResponseFetch,
  type PinnedOrganizationProof,
} from "./response-models";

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
const organizationReadPath =
  "packages/better-auth/src/plugins/organization/routes/crud-org.test.ts";
const organizationReadDigest = "7ea5f22620ba4ea5550a3e1cd4ead88c596b2d7d9187bf9d7219604c336d7469";
const fullOrganizationReads = await selectedPinnedTests(
  organizationReadPath,
  organizationReadDigest,
  "get-full-organization",
  [
    "should get organization by organizationId",
    "should get organization by organizationSlug",
    "should return null when no active organization and no query params",
    "should throw BAD_REQUEST when organization doesn't exist",
    "should include invitations in the response",
    "should prioritize organizationSlug over organizationId when both are provided",
    "should allow listing members with membersLimit",
    "should use default membershipLimit when no membersLimit is specified",
  ],
);
const metadataReads = await selectedPinnedTests(
  organizationReadPath,
  organizationReadDigest,
  "get-organization",
  [
    "should get organization metadata by organizationId",
    "should get organization metadata by organizationSlug",
    "should fall back to the active organization",
    "should return null when no active organization and no query params",
    "should throw BAD_REQUEST when organization doesn't exist",
    "should not include members or invitations unlike getFullOrganization",
  ],
);
const memberReadStart = Date.now();
class MemberReadClock extends Date {
  static override now() {
    return memberReadStart;
  }
}
const memberReads = await selectedPinnedTests(
  "packages/better-auth/src/plugins/organization/routes/crud-members.test.ts",
  "a0b6e4395a221f49cf39c0131483f575b0f1e66018e2e24fcfc8c1a0f1b78f30",
  "listMembers",
  [
    "should return all members",
    "should return all members by organization slug",
    "should limit the number of members",
    "should offset the members",
    "should filter the members",
    "should filter the members verifying the operator functionality",
    "should filter the members with 'in' operator",
    "should filter the members with 'not_in' operator",
    "should filter the members with 'starts_with' operator",
    "should list members by organization id",
  ],
);

async function setup(
  ctx: ScenarioContext,
  profile?: FixtureProfile,
  teamsEnabled = true,
  proof?: PinnedOrganizationProof,
) {
  const actor = ctx.actor("pinned-organization", profile);
  const teams = profile !== undefined && profile !== "server-dispatch";
  const shape =
    profile === "server-dispatch"
      ? "two-factor"
      : profile === undefined || profile === "org-teams"
        ? "full"
        : "core";
  const fetch = fixtureAuthResponseFetch(
    ctx,
    pinnedOrganizationResponseFetch(
      ctx,
      organizationResponseFetch(ctx, actor.fetch, { teams }),
      proof,
    ),
    {
      shape,
      sessions: profile === undefined || profile === "org-teams",
      teams,
    },
  );
  const client = createAuthClient({
    baseURL: `${ctx.baseURL}${profile ? authProfilePath(profile) : "/api/auth"}`,
    plugins: [organizationClient({ teams: { enabled: teamsEnabled } })],
    fetchOptions: {
      customFetchImpl: (input, init) => fetch(input, { ...init, credentials: "omit" }),
    },
  });
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  expect((await client.signUp.email(testUser)).error).toBeNull();
  const verified = new Set<string>();
  const signInWithUser = async (email: string, password: string) => {
    if (profile === undefined && !verified.has(email)) {
      expect(
        (
          await client.sendVerificationEmail({
            email,
            fetchOptions:
              proof === "lifecycle" ? exactJsonResponseOptions(200, { status: true }) : undefined,
          })
        ).error,
      ).toBeNull();
      const outbox = await ctx.rawRequest({
        actor: "pinned-organization",
        path: `/__test/verification-email?email=${encodeURIComponent(email)}`,
      });
      expect(outbox.status).toBe(200);
      const { token } = z.object({ token: z.string() }).parse(outbox.body);
      expect(
        (
          await client.verifyEmail({
            query: { token },
            fetchOptions:
              proof === "lifecycle"
                ? exactJsonResponseOptions(200, { status: true, user: null })
                : undefined,
          })
        ).error,
      ).toBeNull();
      verified.add(email);
    }
    const headers = new Headers();
    const signedIn = await client.signIn.email({
      email,
      password,
      fetchOptions: {
        ...(await exactFixtureEmailSignIn(ctx, email, shape)),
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

async function setupOrganizationReads(
  ctx: ScenarioContext,
  primary: { name: string; slug: string; metadata: Record<string, string> },
  secondary: { name: string; slug: string; metadata: Record<string, string> },
  proof?: PinnedOrganizationProof,
) {
  const bindings = await setup(ctx, "server-dispatch", false, proof);
  const fetchOptions = { headers: bindings.headers };
  const org = await bindings.client.organization.create({ ...primary, fetchOptions });
  const secondOrg = await bindings.client.organization.create({ ...secondary, fetchOptions });
  expect(org.error).toBeNull();
  expect(secondOrg.error).toBeNull();
  const direct = pinnedServerApi(ctx);
  const auth = {
    api: {
      signUpEmail: (options: Parameters<typeof direct>[1]) => direct("signUpEmail", options),
      addMember: (options: Parameters<typeof direct>[1]) => direct("addMember", options),
    },
  };
  return { ...bindings, org, secondOrg, auth };
}

const readOrganizations = [
  { name: "test", slug: "test", metadata: { test: "test" } },
  { name: "test-second", slug: "test-second", metadata: { test: "second-org" } },
] as const;

compatScenario("pinned full organization reads use the published client", async (ctx) => {
  await replayPinnedTests(
    fullOrganizationReads,
    await setupOrganizationReads(ctx, ...readOrganizations),
  );
});

compatScenario("pinned organization metadata reads use the published client", async (ctx) => {
  const bindings = await setupOrganizationReads(
    ctx,
    { name: "meta-org", slug: "meta-org", metadata: { plan: "pro" } },
    { name: "meta-org-second", slug: "meta-org-second", metadata: { plan: "free" } },
    "metadata",
  );
  await replayPinnedTests(metadataReads, bindings);
});

compatScenario("pinned organization member reads use the published client", async (ctx) => {
  const bindings = await setupOrganizationReads(ctx, ...readOrganizations);
  const { auth, client, headers, org } = bindings;
  const created = z
    .object({ id: z.string(), createdAt: wireTimestamp, members: z.tuple([z.unknown()]) })
    .parse(org.data);
  const organizationId = created.id;
  const newUser = z.object({
    user: z.object({ id: z.string(), email: z.string(), name: z.string() }),
  });
  const members = [joinedMember(created.members[0], bindings.user)];
  for (let index = 0; index < 10; index++) {
    const { user } = newUser.parse(
      await auth.api.signUpEmail({
        body: { email: `test${index}@test.com`, name: `test${index}`, password: "password" },
      }),
    );
    const membership = await auth.api.addMember({
      body: { organizationId, userId: user.id, role: "member" },
    });
    members.push(joinedMember(membership, user));
  }
  // The pinned date filter derives its request from Date.now(). Keep the cutoff
  // identical across the two executions while the servers use their own clocks.
  await replayPinnedTests(memberReads, { ...bindings, Date: MemberReadClock });
  for (const filter of [
    { filterOperator: "in" as const, filterValue: ["member", "nonexistent"] },
    { filterOperator: "ends_with" as const, filterValue: "ber" },
    { filterOperator: "starts_with" as const, filterValue: "m_m" },
  ]) {
    const result = await bindings.client.organization.listMembers({
      fetchOptions: { headers: bindings.headers },
      query: { filterField: "role", ...filter },
    });
    expect(result.error).toBeNull();
    expect(result.data?.total).toBe(10);
    expect(result.data?.members.map(({ role }) => role)).toEqual(Array(10).fill("member"));
  }
  const actor = ctx.actor("pinned-organization", "server-dispatch");
  const invalidFilter = await actor.fetch(
    "/api/auth/organization/list-members?filterField=role&filterOperator=in&filterValue=member",
    {
      credentials: "omit",
      headers: bindings.headers,
    },
  );
  expect(invalidFilter.status).toBe(500);
  expect(invalidFilter.headers.get("content-type")).toBeNull();
  expect(await invalidFilter.text()).toBe("");

  async function get(path: string, status = 200) {
    const response = await actor.fetch(path, { credentials: "omit", headers });
    expect(response.status).toBe(status);
    expect(response.headers.get("content-type")).toBe("application/json");
    return response;
  }

  // The write receipts identify every member and timestamp before either collection is read.
  await assertExactJsonModel({ members, total: members.length }, () =>
    get(
      `/api/auth/organization/list-members?organizationId=${organizationId}&sortBy=createdAt&sortDirection=asc`,
    ),
  );

  const invited = await client.organization.inviteMember({
    organizationId,
    email: "collection-invitation@test.com",
    role: "member",
    fetchOptions: { headers },
  });
  expect(invited.error).toBeNull();
  const invitation = z
    .object({ id: z.string(), createdAt: wireTimestamp, expiresAt: wireTimestamp })
    .parse(invited.data);
  const primary = readOrganizations[0];
  await assertExactJsonModel(
    {
      id: organizationId,
      name: primary.name,
      slug: primary.slug,
      logo: null,
      createdAt: created.createdAt,
      metadata: JSON.stringify(primary.metadata),
      members: members.slice(0, 5),
      invitations: [
        {
          ...invitation,
          organizationId,
          email: "collection-invitation@test.com",
          role: "member",
          inviterId: bindings.user.id,
          status: "pending",
        },
      ],
    },
    () =>
      get(
        `/api/auth/organization/get-full-organization?organizationId=${organizationId}&membersLimit=5`,
      ),
  );
  const { code, message } = ORGANIZATION_ERROR_CODES.ORGANIZATION_NOT_FOUND;
  await assertExactJsonModel({ code, message }, () =>
    get("/api/auth/organization/get-full-organization?organizationId=collection-absent", 400),
  );
});

compatScenario(
  "pinned organization lifecycle assertions use the published client",
  async (ctx) => {
    const bindings = await setup(ctx, undefined, true, "lifecycle");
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
  },
  [],
  undefined,
  {
    pinnedOrganizationLifecycleClock: true,
    organizationInvitationAuthPath: "/api/auth",
    organizationInvitationLifetimeMs: 172_800_000,
  },
);

for (const { profile, suite, titles } of invitationSuites) {
  const cases = await selectedPinnedTests(path, digest, suite, titles);
  for (const test of cases) {
    compatScenario(`pinned organization invitations: ${test.name}`, async (ctx) => {
      const bindings = await setup(
        ctx,
        profile,
        true,
        suite === "re-invite without cancelPendingInvitationsOnReInvite still throws"
          ? "duplicate-invite"
          : undefined,
      );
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
