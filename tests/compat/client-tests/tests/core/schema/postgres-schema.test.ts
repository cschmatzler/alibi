import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";
compatScenario(
  "Postgres schemaName migrates and qualifies writes outside the connection search_path",
  async (ctx) => {
    const before = await ctx.rawRequest({ path: "/__test/postgres-schema/state" });
    expect(before.body).toEqual({
      schemaExists: true,
      connectionUsesNamespace: false,
      users: [],
      sessions: [],
    });
    const owner = ctx.actor("owner", "postgres-schema");
    const signup = await owner.client.signUp.email({
      email: ctx.uniqueEmail("postgres-schema"),
      password: "password123",
      name: "Namespace owner",
    });
    expect(signup.error).toBeNull();
    const update = await owner.client.updateUser({ name: "Qualified update" });
    expect(update.error).toBeNull();
    const session = await owner.client.getSession();
    expect(session.data!.user).toMatchObject({
      id: signup.data!.user.id,
      name: "Qualified update",
    });
    const after = await ctx.rawRequest({ path: "/__test/postgres-schema/state" });
    expect(after.body).toEqual({
      schemaExists: true,
      connectionUsesNamespace: false,
      users: [
        { id: signup.data!.user.id, name: "Qualified update", email: signup.data!.user.email },
      ],
      sessions: [{ owner: signup.data!.user.id }],
    });
    await owner.client.signOut();
    const revoked = await ctx.rawRequest({ path: "/__test/postgres-schema/state" });
    expect((revoked.body as any).sessions).toEqual([]);
    return ctx.snapshot({
      before,
      signup,
      update,
      session,
      after: {
        ...after,
        body: {
          ...(after.body as any),
          sessions: (after.body as any).sessions.map((row: any) => ({
            owner: { id: row.owner },
          })),
        },
      },
      revoked,
    });
  },
  ["POST /sign-up/email", "POST /update-user", "GET /get-session", "POST /sign-out"],
  30_000,
  { requiresEnvironment: "BETTER_AUTH_TEST_POSTGRES_URL" },
);

compatScenario(
  "PostgreSQL checks configured schemas outside search_path and diagnoses drift",
  async (ctx) => {
    const expected = {
      before: {
        code: "SCHEMA_MISMATCH",
        findings: ["user", "session", "account", "verification"].map((table) => ({
          kind: "missing-table",
          table,
        })),
        message: [
          "Database schema mismatch",
          "",
          "  Missing tables",
          "    user, session, account, verification",
          "",
          "  help: Run `npx auth migrate` to add the missing tables and columns.",
        ].join("\n"),
      },
      migrated: { status: 200 },
      withTemporaryShadow: { status: 200 },
      cached: { status: 200 },
      drift: {
        code: "SCHEMA_MISMATCH",
        findings: [
          { kind: "missing-column", table: "user", column: "image" },
          { kind: "unexpected-required-column", table: "user", column: "issuer" },
        ],
        message: [
          "Database schema mismatch",
          "",
          "  Missing columns",
          "    user.image",
          "",
          "  Required columns Better Auth never writes",
          "    user.issuer",
          "",
          "  Inserts into user will fail.",
          "",
          "  help: Make the listed columns nullable, give them defaults, or remove them.",
          "        Run `npx auth migrate` to add the missing tables and columns.",
          "",
          "  note: If this column came from Better Auth 1.7.0 through 1.7.2,",
          "        follow the upgrade guide before removing it:",
          "        https://www.better-auth.com/docs/guides/1-7-upgrade-guide",
        ].join("\n"),
      },
      bypass: { status: 200 },
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/postgres-schema-validation`);
      expect(response.status).toBe(200);
      return response;
    });
  },
  [],
  30_000,
  { requiresEnvironment: "BETTER_AUTH_TEST_POSTGRES_URL" },
);
