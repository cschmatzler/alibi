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
      schemaMatrix: {
        generator: "drizzle" | "prisma";
        provider: string;
        id: string;
        extended: boolean;
        schema: string;
        regenerated: string;
      }[];
      cliMatrix: {
        generation: {
          name: string;
          commands: Command[];
          schema: string;
          regenerated: string;
        }[];
        checks: ({ name: string; files: Record<string, string> } & Command)[];
      };
      migration: Command;
      repeated: Command;
      tables: string[];

      diagnostics: {
        configured: { code: number; stderr: string; data: { betterAuth: unknown } };
        missing: { code: number; stderr: string; data: { betterAuth: unknown } };
        malformed: Command;
        options: Command;
        configurations: Record<
          string,
          {
            created: Command;
            initial: unknown;
            merged: Command;
            afterMerge: unknown;
            refused: Command;
            retained: boolean;
          }
        >;
      };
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
    const cases = output.schemaMatrix.map(
      ({ generator, provider, id, extended, schema, regenerated }) => {
        expect(schema).toContain(generator === "drizzle" ? 'from "drizzle-orm' : "model ");
        expect(regenerated).toContain(generator === "drizzle" ? 'from "drizzle-orm' : "model ");
        if (generator === "drizzle") expect(regenerated).toBe(schema);
        return [generator, provider, id, extended];
      },
    );
    const providers = [
      ["drizzle", ["sqlite", "mysql", "pg"]],
      ["prisma", ["sqlite", "mysql", "postgresql"]],
    ] as const;
    expect(cases).toEqual(
      providers.flatMap(([generator, dialects]) =>
        dialects.flatMap((provider) =>
          ["default", "serial", "uuid"].flatMap((id) =>
            [false, true].map((extended) => [generator, provider, id, extended]),
          ),
        ),
      ),
    );
    expect(output.cliMatrix.generation).toHaveLength(6);
    for (const entry of output.cliMatrix.generation) {
      expect(entry.commands.map(({ code }) => code)).toEqual([0, 0]);
      expect(entry.schema).toMatch(/^[a-f0-9]{64}$/);
      expect(entry.regenerated).toMatch(/^[a-f0-9]{64}$/);
    }
    expect(new Set(output.cliMatrix.checks.map(({ name }) => name)).size).toBe(33);
    const migrationDraft = output.cliMatrix.checks.find(
      ({ name }) => name === "generate/explain-populated-column",
    );
    expect(migrationDraft?.files["migration.sql"]).toContain("DO NOT RUN THIS SCRIPT AS IT IS.");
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
    const info = output.diagnostics.configured;
    expect(info).toMatchObject({
      code: 0,
      data: {
        frameworks: [{ name: "react", version: "^19.0.0" }],
        databases: [
          { name: "pg", version: "^8.0.0" },
          { name: "drizzle", version: "^0.45.0" },
        ],
        betterAuth: {
          version: UPSTREAM_VERSION,
          config: {
            baseURL: "http://localhost:3000",
            appName: "Alibi parity fixture",
            secret: "[REDACTED]",
            trustedOrigins: ["https://client.example.test"],
            plugins: [
              {
                name: "diagnostic-probe",
                config: {
                  serviceToken: "[REDACTED]",
                  tokens: "[REDACTED]",
                  privateKey: { pem: "[REDACTED]", version: 2, encrypted: true },
                  callbackURL: "https://client.example.test/callback",
                },
              },
            ],
          },
        },
      },
    });
    expect(output.diagnostics.missing).toMatchObject({
      code: 0,
      data: { betterAuth: { version: UPSTREAM_VERSION, config: null, error: expect.any(String) } },
    });
    expect(output.diagnostics.malformed).toEqual({
      code: 1,
      stdout: "",
      stderr:
        "SyntaxError: <workspace>/project/package.json: Expected property name or '}' in JSON at position 2 (line 1 column 3)",
    });
    expect(output.diagnostics.options.code).toBe(0);
    expect(output.diagnostics.options.stderr).toBe("");
    expect(output.diagnostics.options.stdout).toContain("--manual");
    expect(output.diagnostics.options.stdout).toContain("--open-code");
    const endpoint = "https://mcp.better-auth.com/mcp";
    const manual = output.diagnostics.configurations["mcp.json"]!;
    expect(manual.initial).toEqual({ "better-auth": { url: endpoint } });
    expect(manual.afterMerge).toEqual({
      existing: { url: "https://example.test/mcp" },
      "better-auth": { url: endpoint },
    });
    const openCode = output.diagnostics.configurations["opencode.json"]!;
    const openCodeMcp = { "better-auth": { type: "remote", url: endpoint, enabled: true } };
    expect(openCode.initial).toEqual({
      $schema: "https://opencode.ai/config.json",
      mcp: openCodeMcp,
    });
    expect(openCode.afterMerge).toEqual({
      $schema: "https://opencode.ai/config.json",
      theme: "system",
      mcp: { existing: { type: "local" }, ...openCodeMcp },
    });
    for (const config of [manual, openCode]) {
      expect(config.created.code).toBe(0);
      expect(config.merged.code).toBe(0);
      expect(config.refused.code).toBe(1);
      expect([config.created.stderr, config.merged.stderr, config.refused.stderr]).toEqual([
        "",
        "",
        "",
      ]);
      expect(config.retained).toBe(true);
    }
    return output;
  },
  [],
  90_000,
);
