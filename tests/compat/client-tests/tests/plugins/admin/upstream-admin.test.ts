import { createAuthClient } from "better-auth/client";
import { adminClient } from "better-auth/client/plugins";
import { parseSetCookieHeader, setCookieToHeader } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import { exactJsonResponseOptions } from "../../../support/assurance/exact-json";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { exactFixtureEmailSignIn } from "../../../support/fixture-auth-response";
import { compatScenario } from "../../../support/scenario";
import { adminResponseFetch } from "./response-models";

const path = "packages/better-auth/src/plugins/admin/admin.test.ts";
const digest = "aaa595c6c45d5258fb96d8f7e92397ff0311bfaf31ce898448d80354782f185e";
const users = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should allow admin to get user",
  "should not allow non-admin to get user",
  "should allow admin to create users",
  "should allow admin to create users without password",
  "should allow admin to create user with multiple roles",
  "should not allow non-admin to create users",
  "should allow admin to list users",
  "should list users with search query",
  "should not allow non-admin to list users",
  "should allow admin to count users",
  "should allow to sort users by name",
  "should allow offset and limit",
  "should allow to search users by name",
  "should filter users by id with ne operator",
  "should filter users by _id with ne operator",
  "should allow to combine search and filter",
  "should allow to set user role",
  "should allow to set multiple user roles",
  "should not allow non-admin to set user role",
  "should allow to ban user",
  "should not allow non-admin to ban user",
  "should allow to ban user with reason and expiration",
  "should not allow banned user to sign in",
  "should allow to unban user",
  "should not allow non-admin to unban user",
]);
const sessionListing = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should allow admin to list user sessions",
  "should return 404 from unbanUser when the target user does not exist",
  "should return 404 from banUser when the target user does not exist",
  "should return 404 from setRole when the target user does not exist",
  "should return 404 from admin.updateUser when the target user does not exist",
  "should not allow non-admin to list user sessions",
]);
const impersonationDenials = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should not allow non-admin to impersonate user",
  "should not allow to impersonate admins without impersonate-admins permission",
]);
const impersonationAndRevocation = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should filter impersonated sessions",
  "should allow admin to stop impersonating",
  "should allow admin to revoke user session",
  "should not allow non-admin to revoke user sessions",
  "should allow admin to revoke user sessions",
  "should list with me",
]);
const passwordChangesAndDeletion = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should allow admin to set user password",
  "should not allow admin to set user password with empty userId",
  "should not allow admin to set user password with empty new password",
  "should not allow admin to set user password with a short new password",
  "should not allow admin to set user password with a long new password",
  "should not allow non-admin to set user password",
  "should create a credential account when setting password for a user without one",
  "should return USER_NOT_FOUND when setting password for a non-existent user",
  "should allow admin to delete user",
  "should not allow non-admin to delete user",
]);
const profileUpdates = await selectedPinnedTests(path, digest, "Admin plugin", [
  "should allow admin to update user",
  "should not allow non-admin to update user",
  "should not allow updating password through update-user",
  "should not allow updating the user id through update-user",
  "should revoke sessions when banning a user via update-user",
  "should not allow admins to ban themselves via update-user",
  "should reject email updates that collide with another user",
  "should allow admin to update user email and normalize it",
]);

const persistedUser = z.object({
  user: z.object({ id: z.string() }).nullable(),
  accounts: z.array(
    z.object({ userId: z.string(), providerId: z.string(), accountId: z.string() }),
  ),
});

type ExpectedRejection = { path: string; options: ReturnType<typeof exactJsonResponseOptions> };
const forbiddenResponses = (
  [
    [
      "should not allow non-admin to get user",
      "get-user",
      "YOU_ARE_NOT_ALLOWED_TO_GET_USER",
      "You are not allowed to get user",
    ],
    [
      "should not allow non-admin to create users",
      "create-user",
      "YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS",
      "You are not allowed to create users",
    ],
    [
      "should not allow non-admin to set user role",
      "set-role",
      "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE",
      "You are not allowed to change users role",
    ],
    [
      "should not allow non-admin to ban user",
      "ban-user",
      "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS",
      "You are not allowed to ban users",
    ],
    [
      "should not allow non-admin to unban user",
      "unban-user",
      "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS",
      "You are not allowed to ban users",
    ],
    [
      "should not allow non-admin to impersonate user",
      "impersonate-user",
      "YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS",
      "You are not allowed to impersonate users",
    ],
    [
      "should not allow non-admin to revoke user sessions",
      "revoke-user-sessions",
      "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS",
      "You are not allowed to revoke users sessions",
    ],
    [
      "should not allow non-admin to set user password",
      "set-user-password",
      "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD",
      "You are not allowed to set users password",
    ],
    [
      "should not allow non-admin to delete user",
      "remove-user",
      "YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS",
      "You are not allowed to delete users",
    ],
    [
      "should not allow non-admin to update user",
      "update-user",
      "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS",
      "You are not allowed to update users",
    ],
  ] as const
).map(
  ([test, route, code, message]) =>
    [
      `Admin plugin > ${test}`,
      {
        path: `/api/auth/admin/${route}`,
        options: exactJsonResponseOptions(403, { code, message }),
      },
    ] as const,
);
const expectedRejections = new Map<string, ExpectedRejection>(forbiddenResponses);
expectedRejections.set("Admin plugin > should not allow banned user to sign in", {
  path: "/api/auth/sign-in/email",
  options: exactJsonResponseOptions(403, {
    code: "BANNED_USER",
    message:
      "You have been banned from this application. Please contact support if you believe this is an error.",
  }),
});

compatScenario(
  "pinned admin assertions cover user and session operations through the published client",
  async (ctx) => {
    const actor = ctx.actor("pinned-admin");
    const fetch = adminResponseFetch(ctx, actor.fetch);
    let activeRejection: { model: ExpectedRejection; responses: number } | undefined;
    const client = createAuthClient({
      baseURL: ctx.baseURL,
      plugins: [adminClient()],
      fetchOptions: {
        async customFetchImpl(input, init) {
          const response = await fetch(input, { ...init, credentials: "omit" });
          const pathname = new URL(input instanceof Request ? input.url : input, ctx.baseURL)
            .pathname;
          if (pathname === activeRejection?.model.path) {
            await activeRejection.model.options.onResponse({ response });
            activeRejection.responses++;
          }
          return response;
        },
      },
    });
    const signInWithUser = async (email: string, password: string) => {
      const headers = new Headers();
      const result = await client.signIn.email({
        email,
        password,
        fetchOptions: {
          ...(await exactFixtureEmailSignIn(ctx, email, "full")),
          onSuccess({ response }) {
            const cookie = parseSetCookieHeader(response.headers.get("set-cookie") ?? "").get(
              "better-auth.session_token",
            )?.value;
            if (cookie) headers.set("cookie", `better-auth.session_token=${cookie}`);
          },
        },
      });
      expect(result.error).toBeNull();
      expect(headers.has("cookie")).toBe(true);
      return { headers, res: result.data };
    };
    const adminUser = { email: "test@test.com", password: "test123456", name: "Admin" };
    const adminSignup = await client.signUp.email(adminUser);
    expect(adminSignup.error).toBeNull();
    await ctx.promoteAdmin({ email: adminUser.email });
    const { headers: adminHeaders } = await signInWithUser(adminUser.email, adminUser.password);

    const other = { email: "user@test.com", password: "password", name: "Test User" };
    const signedUp = await client.signUp.email(other);
    expect(signedUp.error).toBeNull();
    const testNonAdminUser = { ...other, id: signedUp.data!.user.id };
    const { headers: userHeaders } = await signInWithUser(other.email, other.password);
    for (const userId of [adminSignup.data!.user.id, testNonAdminUser.id]) {
      const verified = await client.admin.updateUser({
        userId,
        data: { emailVerified: true },
        fetchOptions: { headers: adminHeaders },
      });
      expect(verified.data?.emailVerified).toBe(true);
    }

    const readState = async (userId: string) =>
      persistedUser.parse(await ctx.readUserState({ userId }));
    const auth = {
      $context: Promise.resolve({
        internalAdapter: {
          findUserById: async (id: string) => (await readState(id)).user,
          findCredentialAccount: async (id: string) =>
            (await readState(id)).accounts.find((account) => account.providerId === "credential"),
        },
      }),
    };
    const data = { email: "impersonate@mail.com", password: "password", name: "Impersonate User" };
    const impersonateHeaders = new Headers();
    const bindings = {
      client,
      expect,
      adminHeaders,
      userHeaders,
      testNonAdminUser,
      signInWithUser,
      newUser: undefined as { email: string; id: string } | undefined,
      data,
      impersonateHeaders,
      cookieSetter: setCookieToHeader,
      auth,
    };
    async function replay(cases: typeof users, shared: readonly (keyof typeof bindings)[] = []) {
      for (const test of cases) {
        const model = expectedRejections.get(test.name);
        const evidence = model && { model, responses: 0 };
        activeRejection = evidence;
        try {
          await replayPinnedTests([test], bindings, shared);
          if (evidence) expect(evidence.responses, test.name).toBe(1);
        } finally {
          activeRejection = undefined;
        }
      }
    }

    await replay(users, ["newUser"]);
    expect(bindings.newUser).toBeDefined();
    const sorted = async (sortBy: string) => {
      const result = await client.admin.listUsers({
        query: {
          sortBy,
          sortDirection: "desc",
          filterField: "id",
          filterValue: testNonAdminUser.id,
        },
        fetchOptions: { headers: adminHeaders },
      });
      expect(result.error).toBeNull();
      expect(result.data?.users.map(({ id }) => id)).toEqual([testNonAdminUser.id]);
      return result.data;
    };
    expect(await sorted("_id")).toEqual(await sorted("id"));
    await signInWithUser(bindings.newUser!.email, "test");
    await replay(sessionListing);
    await replay(impersonationDenials);

    // The upstream session cases start with a signed-up target and one active impersonation.
    const target = await client.signUp.email(data);
    expect(target.error).toBeNull();
    const impersonated = await client.admin.impersonateUser(
      { userId: target.data!.user.id },
      { headers: adminHeaders, onSuccess: setCookieToHeader(impersonateHeaders) },
    );
    expect(impersonated.data?.user.id).toBe(target.data!.user.id);

    await replay(impersonationAndRevocation);
    await replay(passwordChangesAndDeletion);
    await replay(profileUpdates);
  },
);
