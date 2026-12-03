import { expect } from "vitest";

import {
  assertExactJsonResponses,
  exactJsonResponseOptions,
} from "../../../support/assurance/exact-json";
import { exactFixtureSession, exactFixtureSignup } from "../../../support/fixture-auth-response";
import { compatScenario } from "../../../support/scenario";
compatScenario(
  "configured snake casing retains public field names and physical owner writes",
  async (ctx) => {
    const owner = ctx.actor("owner", "snake-casing");
    const email = ctx.uniqueEmail("casing");
    const signup = await owner.client.signUp.email({
      email,
      password: "password123",
      name: "Original casing",
      fetchOptions: exactFixtureSignup(ctx, email, "full"),
    });
    expect(signup.error).toBeNull();
    const updated = await owner.client.updateUser(
      { name: "Updated casing" },
      exactJsonResponseOptions(200, { status: true }),
    );
    expect(updated.error).toBeNull();
    const session = await owner.client.getSession({
      fetchOptions: await exactFixtureSession(ctx, email, "full"),
    });
    expect(session.data!.user).toMatchObject({
      id: signup.data!.user.id,
      name: "Updated casing",
      emailVerified: false,
    });
    const persisted = await ctx.rawRequest({
      path: `/__test/casing/state?userId=${signup.data!.user.id}`,
    });
    expect(persisted.body).toEqual({
      users: [
        {
          id: signup.data!.user.id,
          name: "Updated casing",
          email: signup.data!.user.email,
          verified: 0,
        },
      ],
      sessions: [{ owner: signup.data!.user.id }],
    });
    const schema = await owner.client.$fetch<any>("/open-api/generate-schema", {
      method: "GET",
      hookOptions: { cloneResponse: false },
      onResponse: async ({ response }) => {
        expect(response.status).toBe(200);
        const reference = await owner.fetch("/api/auth/reference");
        expect(reference.status).toBe(200);
        await assertExactJsonResponses(response, reference, "openapi-html");
      },
    });
    expect(schema.error).toBeNull();
    const properties =
      schema.data.paths["/sign-up/email"].post.requestBody.content["application/json"].schema
        .properties;
    expect(properties).toHaveProperty("email");
    expect(properties).toHaveProperty("password");
    expect(properties).toHaveProperty("name");
    expect(properties).not.toHaveProperty("email_verified");
    return ctx.snapshot({
      signup,
      updated,
      session,
      persisted: {
        ...persisted,
        body: {
          ...(persisted.body as any),
          sessions: (persisted.body as any).sessions.map((row: any) => ({ userId: row.owner })),
        },
      },
      schemaFields: Object.keys(properties).sort(),
    });
  },
  [
    "POST /sign-up/email",
    "POST /update-user",
    "GET /get-session",
    "GET /open-api/generate-schema",
    "GET /reference",
  ],
);
