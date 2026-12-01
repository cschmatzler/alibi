import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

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
