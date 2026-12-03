import { expect } from "vitest";

import { UPSTREAM_VERSION } from "../../support/config";
import { compatScenario } from "../../support/scenario";

type Command = { code: number; stdout: string; stderr: string };
type Generation = Command & { schema: string | null };

compatScenario(
  "the Alibi project CLI retains pinned commands and creates the initial SQLite admin",
  async (ctx) => {
    const response = await ctx.rawRequest({ path: "/api/auth/__test/cli-project-commands" });
    expect(response.status).toBe(200);
    const output = response.body as {
      version: Command;
      help: Record<string, Command>;
      generation: Record<"drizzle" | "prisma" | "kysely", Generation[]>;
      migration: Command;
      repeated: Command;
      tables: string[];
      admin: {
        missingPlugin: Command;
        migration: Command;
        invalidEmail: Command;
        invalidData: Command;
        invalidShape: Command;
        first: Command & { displayedStoredUser: boolean };
        second: Command & { displayedStoredUser: boolean };
        refused: Command;
        duplicate: Command;
        signedInEmail: string;
        users: unknown[];
        accounts: unknown[];
      };
    };
    expect(output.version).toEqual({ code: 0, stdout: `${UPSTREAM_VERSION}\n`, stderr: "" });
    expect(Object.keys(output.help)).toHaveLength(10);
    for (const [command, help] of Object.entries(output.help)) {
      expect(help).toMatchObject({ code: 0, stderr: "" });
      expect(help.stdout).toMatch(new RegExp(`^Usage: .*\\b${command}\\b`));
    }
    const declarations = {
      drizzle: 'sqliteTable("user"',
      prisma: "model User {",
      kysely: 'create table "user"',
    };
    for (const adapter of ["drizzle", "prisma", "kysely"] as const) {
      const generated = output.generation[adapter];
      expect(generated).toHaveLength(3);
      for (const result of generated) {
        expect(result).toMatchObject({
          code: 0,
          stdout: "🚀 Schema was generated successfully!\n",
        });
        expect(result.schema).toContain(declarations[adapter]);
        expect(result.schema).toBe(generated[0]?.schema);
      }
    }
    expect(output.migration.code).toBe(0);
    expect(output.migration.stdout).toContain("The migration will affect the following:");
    expect(output.repeated.code).toBe(0);
    expect(output.repeated.stdout).toContain("No migrations needed.");
    expect(output.tables).toEqual(["account", "session", "user", "verification"]);
    expect(output.admin.migration.code).toBe(0);
    for (const [result, message] of [
      [output.admin.missingPlugin, "The admin plugin is required."],
      [output.admin.invalidEmail, "Invalid email address."],
      [output.admin.invalidData, "--data must be valid JSON."],
      [output.admin.invalidShape, "--data must be a JSON object."],
    ] as const) {
      expect(result.code).toBe(1);
      expect(result.stderr).toContain(message);
    }
    expect(output.admin.first).toMatchObject({
      code: 0,
      displayedStoredUser: true,
      stdout:
        "Admin user created successfully.\nUser ID: <stored user>\nEmail: admin@example.test\nRole: admin\n",
    });
    expect(output.admin.refused.code).toBe(2);
    expect(output.admin.refused.stderr).toContain("--yes");
    expect(output.admin.duplicate).toMatchObject({
      code: 1,
      stderr: "Error: User already exists. Use another email.\n",
    });
    expect(output.admin.second).toMatchObject({
      code: 0,
      displayedStoredUser: true,
      stdout:
        "Admin user created successfully.\nUser ID: <stored user>\nEmail: second@example.test\nRole: user\n",
    });
    expect(output.admin.signedInEmail).toBe("second@example.test");
    expect(output.admin.users).toEqual([
      { name: "Admin", email: "admin@example.test", role: "admin", emailVerified: 0, image: null },
      {
        name: "Operations",
        email: "second@example.test",
        role: "user",
        emailVerified: 1,
        image: "https://example.test/operations.png",
      },
    ]);
    expect(output.admin.accounts).toEqual([
      {
        email: "admin@example.test",
        providerId: "credential",
        hasPassword: 1,
        accountLinked: true,
      },
      {
        email: "second@example.test",
        providerId: "credential",
        hasPassword: 1,
        accountLinked: true,
      },
    ]);
    return output;
  },
  [],
  90_000,
);
