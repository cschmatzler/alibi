import { expect } from "vitest";

import { UPSTREAM_VERSION } from "../../support/config";
import { compatScenario, type ScenarioContext } from "../../support/scenario";

type Command = { code: number; stdout: string; stderr: string };
type Generation = Command & { schema: string | null };
type SchemaMatrix = {
  schemaMatrix: {
    generator: "drizzle" | "prisma";
    provider: string;
    id: string;
    extended: boolean;
    schema: string;
    regenerated: string;
  }[];
  generation: {
    name: string;
    commands: Command[];
    schema: string;
    regenerated: string;
  }[];
};
type OfflineCheck = Command & { name: string; files: Record<string, string> };

async function observeArea<Output>(ctx: ScenarioContext, area: string): Promise<Output> {
  const response = await ctx.rawRequest({ path: `/api/auth/__test/cli-project-commands/${area}` });
  expect(response.status).toBe(200);
  return response.body as Output;
}

compatScenario(
  "the Alibi project CLI retains the pinned version and command help",
  async (ctx) => {
    const output = await observeArea<{
      version: Command;
      help: Record<string, Command>;
    }>(ctx, "help");
    expect(output.version).toEqual({ code: 0, stdout: `${UPSTREAM_VERSION}\n`, stderr: "" });
    expect(Object.keys(output.help)).toHaveLength(10);
    for (const [command, help] of Object.entries(output.help)) {
      expect(help).toMatchObject({ code: 0, stderr: "" });
      expect(help.stdout).toMatch(new RegExp(`^Usage: .*\\b${command}\\b`));
    }
    return output;
  },
  [],
  90_000,
);

compatScenario(
  "the Alibi project CLI reports configured, missing, and malformed project diagnostics",
  async (ctx) => {
    const output = await observeArea<{
      configured: { code: number; stderr: string; data: { betterAuth: unknown } };
      missing: { code: number; stderr: string; data: { betterAuth: unknown } };
      malformed: Command;
    }>(ctx, "diagnostics");
    const info = output.configured;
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
    expect(output.missing).toMatchObject({
      code: 0,
      data: { betterAuth: { version: UPSTREAM_VERSION, config: null, error: expect.any(String) } },
    });
    expect(output.malformed).toEqual({
      code: 1,
      stdout: "",
      stderr:
        "SyntaxError: <workspace>/project/package.json: Expected property name or '}' in JSON at position 2 (line 1 column 3)",
    });
    return output;
  },
  [],
  90_000,
);

compatScenario(
  "the Alibi project CLI creates and merges MCP configurations",
  async (ctx) => {
    const output = await observeArea<{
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
    }>(ctx, "mcp-configuration");
    expect(output.options.code).toBe(0);
    expect(output.options.stderr).toBe("");
    expect(output.options.stdout).toContain("--manual");
    expect(output.options.stdout).toContain("--open-code");
    const endpoint = "https://mcp.better-auth.com/mcp";
    const manual = output.configurations["mcp.json"]!;
    expect(manual.initial).toEqual({ "better-auth": { url: endpoint } });
    expect(manual.afterMerge).toEqual({
      existing: { url: "https://example.test/mcp" },
      "better-auth": { url: endpoint },
    });
    const openCode = output.configurations["opencode.json"]!;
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

compatScenario(
  "the Alibi project CLI generates SQLite schemas from different working directory flags",
  async (ctx) => {
    const output = await observeArea<Record<"drizzle" | "prisma" | "kysely", Generation[]>>(
      ctx,
      "sqlite-generation",
    );
    const declarations = {
      drizzle: 'sqliteTable("user"',
      prisma: "model User {",
      kysely: 'create table "user"',
    };
    for (const adapter of ["drizzle", "prisma", "kysely"] as const) {
      const generated = output[adapter];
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
    return output;
  },
  [],
  90_000,
);

compatScenario(
  "the Alibi project CLI migrates SQLite and creates the initial admin",
  async (ctx) => {
    const output = await observeArea<{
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
    }>(ctx, "sqlite-setup");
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

const offlineAreas = [
  ["offline-prisma", "Prisma schema commands", ["prisma"], 9],
  ["offline-drizzle", "Drizzle schema commands", ["drizzle"], 3],
  ["offline-schema-commands", "generate and migrate commands", ["generate", "migrate"], 14],
  ["offline-project-info", "info and init commands", ["info", "init"], 7],
] as const;

for (const [area, commands, prefixes, count] of offlineAreas) {
  compatScenario(
    `the Alibi project CLI matches pinned offline ${commands}`,
    async (ctx) => {
      const checks = await observeArea<OfflineCheck[]>(ctx, area);
      const names = new Set(checks.map(({ name }) => name));
      expect(checks).toHaveLength(count);
      expect(names.size).toBe(count);
      for (const name of names) {
        expect(prefixes.some((prefix) => name.startsWith(`${prefix}/`))).toBe(true);
      }
      if (area === "offline-schema-commands") {
        const migrationDraft = checks.find(
          ({ name }) => name === "generate/explain-populated-column",
        );
        expect(migrationDraft?.files["migration.sql"]).toContain(
          "DO NOT RUN THIS SCRIPT AS IT IS.",
        );
      }
      return checks;
    },
    [],
    90_000,
  );
}

const schemaAreas = [
  ["drizzle", "sqlite", 1],
  ["drizzle", "mysql", 1],
  ["drizzle", "pg", 2],
  ["prisma", "sqlite", 0],
  ["prisma", "mysql", 1],
  ["prisma", "postgresql", 1],
] as const;

for (const [generator, provider, commandPairs] of schemaAreas) {
  compatScenario(
    `the Alibi project CLI matches pinned ${generator} schemas for ${provider}`,
    async (ctx) => {
      const output = await observeArea<SchemaMatrix>(ctx, `schema-${generator}-${provider}`);
      const declaration = generator === "drizzle" ? 'from "drizzle-orm' : "model ";
      const cases = output.schemaMatrix.map((row) => {
        expect(row.schema).toContain(declaration);
        expect(row.regenerated).toContain(declaration);
        if (generator === "drizzle") expect(row.regenerated).toBe(row.schema);
        return [row.generator, row.provider, row.id, row.extended];
      });
      expect(cases).toEqual(
        ["default", "serial", "uuid"].flatMap((id) =>
          [false, true].map((extended) => [generator, provider, id, extended]),
        ),
      );
      expect(output.generation).toHaveLength(commandPairs);
      for (const entry of output.generation) {
        expect(entry.commands.map(({ code }) => code)).toEqual([0, 0]);
        expect(entry.schema).toMatch(/^[a-f0-9]{64}$/);
        expect(entry.regenerated).toMatch(/^[a-f0-9]{64}$/);
      }
      return output;
    },
    [],
    90_000,
  );
}
