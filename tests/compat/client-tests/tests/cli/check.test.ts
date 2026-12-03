import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

const success = (source = "the live database") => ({
  code: 0,
  stdout: `Schema check passed against ${source}.\n`,
  stderr: "",
});
const failure = (message: string, code = 2) => ({ code, stdout: "", stderr: `${message}\n` });
const invalid = failure("Could not load the Better Auth configuration.");
const mismatch = (engine: string, hint: string) =>
  failure(`${engine} schema mismatch\n\n  Missing columns\n    user.image\n\n  help: ${hint}`, 1);

const discovery = [
  ["root", "the project root"],
  ["src", "src"],
  ["app", "app"],
].map(
  ([area, directory], baseIndex) =>
    [
      `discovery-${area}`,
      `the CLI discovers project auth configs under ${directory}`,
      Object.fromEntries(
        Array.from({ length: 7 }, (_, index) => [`discovery-${baseIndex * 7 + index}`, success()]),
      ),
    ] as const,
);

const configChecks = [
  ...discovery,
  [
    "explicit-paths",
    "the CLI resolves explicit auth configuration paths",
    {
      "missing-explicit": invalid,
      extensionless: success(),
      "caller-relative-config": success(),
      "caller-relative-conflict": success(),
      "extension-order": success(),
      "directory-index": success(),
      "hidden-explicit": invalid,
      "empty-explicit": success(),
    },
  ],
  [
    "c12-paths",
    "the CLI resolves auth configuration paths through C12",
    {
      "caller-relative-conflict-c12": success(),
      "extension-order-c12": success(),
      "directory-index-c12": success(),
      "hidden-explicit-c12": invalid,
    },
  ],
  [
    "discovery-fallbacks",
    "the CLI handles hidden, missing, and invalid discovered auth configs",
    {
      "no-config": failure("No Better Auth configuration found. Pass --config to select one."),
      "empty-discovery": success(),
      "invalid-first": invalid,
      "load-error": invalid,
      "hidden-config": success(),
    },
  ],
  [
    "dotenv",
    "the CLI loads dotenv overrides and interpolation for auth configs",
    { dotenv: success(), "dotenv-expansion": success() },
  ],
  [
    "project-modules",
    "the CLI loads project aliases, JSX, and framework modules in auth configs",
    {
      "referenced-alias": success(),
      jsx: success(),
      sveltekit: success(),
      workers: success(),
      "vite-assets": success(),
    },
  ],
  [
    "adapter-checks",
    "the CLI checks configured adapters and redacts connection diagnostics",
    {
      "json-context": failure('Schema validation is not available for adapter "fixture-json".'),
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
    },
  ],
] as const;

for (const [area, scenario, expected] of configChecks) {
  compatScenario(
    scenario,
    async (ctx) =>
      assertExactJsonModel(expected, async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/cli-config-check/${area}`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      }),
    [],
    240_000,
  );
}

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
