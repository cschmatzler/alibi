import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

compatScenario(
  "the CLI resolves project auth configs and reports the configured adapter schema check",
  async (ctx) => {
    const success = (source = "the live database") => ({
      code: 0,
      stdout: `Schema check passed against ${source}.\n`,
      stderr: "",
    });
    const failure = (message: string, code = 2) => ({ code, stdout: "", stderr: `${message}\n` });
    const invalid = failure("Could not load the Better Auth configuration.");
    const mismatch = (engine: string, hint: string) =>
      failure(
        `${engine} schema mismatch\n\n  Missing columns\n    user.image\n\n  help: ${hint}`,
        1,
      );
    const expected = {
      ...Object.fromEntries(
        Array.from({ length: 21 }, (_, index) => [`discovery-${index}`, success()]),
      ),
      "no-config": failure("No Better Auth configuration found. Pass --config to select one."),
      "missing-explicit": invalid,
      extensionless: success(),
      "caller-relative-config": success(),
      "caller-relative-conflict": success(),
      "caller-relative-conflict-c12": success(),
      "extension-order": success(),
      "extension-order-c12": success(),
      "directory-index": success(),
      "directory-index-c12": success(),
      "hidden-explicit": invalid,
      "hidden-explicit-c12": invalid,
      "json-context": failure('Schema validation is not available for adapter "fixture-json".'),
      "empty-explicit": success(),
      "empty-discovery": success(),
      "invalid-first": invalid,
      "load-error": invalid,
      dotenv: success(),
      "hidden-config": success(),
      "dotenv-expansion": success(),
      "referenced-alias": success(),
      jsx: success(),
      sveltekit: success(),
      workers: success(),
      "vite-assets": success(),
      drizzle: success("the configured Drizzle schema"),
      "drizzle-drift": mismatch(
        "Drizzle",
        "Run `npx auth generate` to refresh the Drizzle schema, then apply it with your migration tool.",
      ),
      prisma: success("the generated Prisma client model"),
      "prisma-drift": mismatch(
        "Prisma",
        "Run `npx auth generate` to refresh the Prisma schema, then run `prisma migrate`.",
      ),
      unchecked: failure('Schema validation is not available for adapter "memory".'),
      "driver-error": failure(
        "Could not validate the schema (ECONNREFUSED). Check the auth configuration and database connection.",
      ),
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/cli-config-check`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  240_000,
);

compatScenario(
  "the CLI checks SQLite schema and reports failures with distinct exit codes",
  async (ctx) => {
    const success = {
      code: 0,
      stdout: "Schema check passed against the live database.\n",
      stderr: "",
    };
    const expected = {
      missing: {
        code: 2,
        stdout: "",
        stderr: 'The directory "<workspace>/missing" does not exist.\n',
      },
      nonDirectory: {
        code: 2,
        stdout: "",
        stderr: 'The path "<workspace>/db.sqlite" is not a directory.\n',
      },
      nonDirectoryParent: {
        code: 2,
        stdout: "",
        stderr: 'Could not access the directory "<workspace>/db.sqlite/child" (ENOTDIR).\n',
      },
      lexicalParent: success,
      emptyCwd: success,
      valid: success,
      subcommand: success,
      drift: {
        code: 1,
        stdout: "",
        stderr:
          "Database schema mismatch\n\n  Missing columns\n    user.image\n\n  help: Run `npx auth migrate` to add the missing tables and columns.\n",
      },
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/cli-check`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);
