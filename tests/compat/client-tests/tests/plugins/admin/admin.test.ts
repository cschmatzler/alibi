import { expect } from "vitest";
import { z } from "zod";

import {
  committedFixtureUserByEmail,
  committedFixtureUserSessions,
  exactFixtureEmailSignIn,
} from "../../../support/fixture-auth-response";
import { compatScenario } from "../../../support/scenario";
import { adminActor, signUpAndPromoteAdmin } from "./helpers";
import { exactAdminBody } from "./response-models";

compatScenario("admin get-user and update-user match TS", async (ctx) => {
  const admin = await signUpAndPromoteAdmin(ctx, "admin", "admin-admin-get", "Admin Admin");
  const targetEmail = ctx.uniqueEmail("admin-target");

  const createUser = await admin.adminClient.admin.createUser({
    email: targetEmail,
    password: "password123",
    name: "Admin Target",
  });

  const targetId = createUser.data?.user.id ?? "";

  const getUser = await admin.adminClient.admin.getUser({
    query: {
      id: targetId,
    },
  });

  const updateUser = await admin.adminClient.admin.updateUser({
    userId: targetId,
    data: {
      name: "Updated Admin Target",
      role: "admin",
    },
  });

  return {
    createUser: ctx.snapshot(createUser),
    getUser: ctx.snapshot(getUser),
    updateUser: ctx.snapshot(updateUser),
  };
});

compatScenario(
  "admin create-user, set-role, set-user-password, and remove-user match TS",
  async (ctx) => {
    const admin = await signUpAndPromoteAdmin(ctx, "admin", "admin-admin-crud", "Admin Admin");
    const createdEmail = ctx.uniqueEmail("admin-created");
    const passwordlessEmail = ctx.uniqueEmail("admin-passwordless");

    const createUser = await admin.adminClient.admin.createUser({
      email: createdEmail,
      password: "password123",
      name: "Created User",
      role: ["user", "admin"],
    });

    const createPasswordlessUser = await admin.adminClient.admin.createUser({
      email: passwordlessEmail,
      name: "Passwordless User",
      role: "user",
    });

    const duplicateEmail = await admin.adminClient.admin.createUser({
      email: createdEmail,
      password: "password123",
      name: "Duplicate User",
    });

    const createdUserId = createUser.data?.user.id ?? "";
    const setRole = await admin.adminClient.admin.setRole({
      userId: createdUserId,
      role: ["admin", "user"],
    });

    const setUserPassword = await admin.adminClient.admin.setUserPassword({
      userId: createdUserId,
      newPassword: "newpassword123",
    });

    const signInWithNewPassword = await admin.client.signIn.email({
      email: createdEmail,
      password: "newpassword123",
      fetchOptions: await exactFixtureEmailSignIn(ctx, createdEmail, "full"),
    });

    const removeUser = await admin.adminClient.admin.removeUser({
      userId: createdUserId,
    });

    const passwordlessSignIn = await admin.client.signIn.email({
      email: passwordlessEmail,
      password: "anypassword123",
    });

    return {
      createUser: ctx.snapshot(createUser),
      createPasswordlessUser: ctx.snapshot(createPasswordlessUser),
      duplicateEmail: ctx.snapshot(duplicateEmail),
      setRole: ctx.snapshot(setRole),
      setUserPassword: ctx.snapshot(setUserPassword),
      signInWithNewPassword: {
        dataPresent: signInWithNewPassword.data !== null,
        error: ctx.snapshot(signInWithNewPassword.error),
      },
      removeUser: ctx.snapshot(removeUser),
      passwordlessSignIn: ctx.snapshot(passwordlessSignIn),
    };
  },
);

compatScenario("admin list-users and has-permission match TS", async (ctx) => {
  const admin = await signUpAndPromoteAdmin(ctx, "admin", "admin-admin-list", "Admin Admin");
  const member = adminActor(ctx, "member");
  const memberEmail = ctx.uniqueEmail("admin-member");
  const alphaEmail = ctx.uniqueEmail("admin-list-user");
  await member.client.signUp.email({
    email: memberEmail,
    password: "password123",
    name: "Admin Member",
  });

  await admin.adminClient.admin.createUser({
    email: alphaEmail,
    password: "password123",
    name: "Alpha User",
    role: "user",
  });

  const listUsers = await admin.adminClient.admin.listUsers({
    query: {
      limit: 2,
      offset: 0,
      searchField: "name",
      searchOperator: "contains",
      searchValue: "User",
      sortBy: "name",
      sortDirection: "asc",
      filterField: "role",
      filterOperator: "contains",
      filterValue: "user",
    },
    fetchOptions: exactAdminBody({
      users: [await committedFixtureUserByEmail(ctx, alphaEmail)],
      total: 1,
      limit: 2,
    }),
  });

  const adminHasPermission = await admin.adminClient.admin.hasPermission({
    permissions: {
      user: ["create", "update"],
    },
    fetchOptions: exactAdminBody({ error: null, success: true }),
  });

  const memberHasPermission = await member.adminClient.admin.hasPermission({
    permissions: {
      user: ["create"],
    },
  });

  return {
    listUsers: ctx.snapshot(listUsers),
    adminHasPermission: ctx.snapshot(adminHasPermission),
    memberHasPermission: ctx.snapshot(memberHasPermission),
  };
});

compatScenario(
  "admin collections preserve complete user pages and unexpired session rows",
  async (ctx) => {
    await signUpAndPromoteAdmin(ctx, "collection-admin", "admin-collection-admin");
    const admin = adminActor(ctx, "collection-admin");
    const target = adminActor(ctx, "collection-target");
    const password = "password123";
    const email = ctx.uniqueEmail("admin-collection-target");
    const signedUp = await target.client.signUp.email({
      email,
      password,
      name: "Collection Target",
    });
    expect(signedUp.error).toBeNull();
    const userId = z.string().parse(signedUp.data?.user.id);
    for (let index = 0; index < 2; index++) {
      expect((await target.client.signIn.email({ email, password })).error).toBeNull();
    }
    const expectedSessions = await committedFixtureUserSessions(ctx, userId);
    const ownSessions = await ctx.rawRequest({
      actor: "collection-target",
      path: "/api/auth/list-sessions",
      expectedJson: expectedSessions,
    });
    expect(ownSessions.status).toBe(200);
    const sessionRows = z.array(z.record(z.string(), z.json())).parse(ownSessions.body);
    expect(sessionRows.map((row) => row.userId)).toEqual(Array(3).fill(userId));

    const collectionUsers = [];
    for (let index = 0; index < 4; index++) {
      const created = await admin.adminClient.admin.createUser({
        email: ctx.uniqueEmail(`admin-collection-${index}`),
        name: `Parity Collection ${index}`,
        role: "user",
      });
      expect(created.error).toBeNull();
      const id = z.string().parse(created.data?.user.id);
      const stored = await ctx.rawRequest({
        actor: "collection-admin",
        path: `/api/auth/admin/get-user?id=${encodeURIComponent(id)}`,
      });
      expect(stored.status).toBe(200);
      expect(stored.body).toMatchObject({ id, name: `Parity Collection ${index}` });
      collectionUsers.push(z.json().parse(stored.body));
    }

    const usersPath = "/api/auth/admin/list-users";
    const page = await ctx.rawRequest({
      actor: "collection-admin",
      path: `${usersPath}?searchField=name&searchValue=Parity%20Collection&sortBy=name&limit=3&offset=1`,
      expectedJson: { users: collectionUsers.slice(1), total: 4, limit: 3, offset: 1 },
    });
    expect(page.status).toBe(200);

    const sessionsPath = "/api/auth/admin/list-user-sessions";
    const sessions = await ctx.rawRequest({
      actor: "collection-admin",
      path: sessionsPath,
      method: "POST",
      json: { userId },
      expectedJson: { sessions: sessionRows },
    });
    expect(sessions.status).toBe(200);

    for (const [path, code, message] of [
      [usersPath, "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS", "You are not allowed to list users"],
      [
        sessionsPath,
        "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS",
        "You are not allowed to list users sessions",
      ],
    ] as const) {
      const denied = await ctx.rawRequest({
        actor: "collection-target",
        path,
        ...(path === sessionsPath && { method: "POST", json: { userId } }),
        expectedJson: { code, message },
      });
      expect(denied.status).toBe(403);
    }
  },
);
