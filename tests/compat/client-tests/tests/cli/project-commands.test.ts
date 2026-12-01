import { expect } from "vitest";

import { UPSTREAM_VERSION } from "../../support/config";
import { compatScenario } from "../../support/scenario";

type Command = { code: number; stdout: string; stderr: string };

compatScenario(
  "the Alibi project CLI retains pinned command help and migrates a SQLite project",
  async (ctx) => {
    const response = await ctx.rawRequest({ path: "/api/auth/__test/cli-project-commands" });
    expect(response.status).toBe(200);
    const output = response.body as {
      version: Command;
      help: Record<string, Command>;
      migration: Command;
      repeated: Command;
      tables: string[];
    };
    expect(output.version).toEqual({ code: 0, stdout: `${UPSTREAM_VERSION}\n`, stderr: "" });
    expect(Object.keys(output.help)).toHaveLength(10);
    for (const [command, help] of Object.entries(output.help)) {
      expect(help).toMatchObject({ code: 0, stderr: "" });
      expect(help.stdout).toMatch(new RegExp(`^Usage: .*\\b${command}\\b`));
    }
    expect(output.migration.code).toBe(0);
    expect(output.migration.stdout).toContain("The migration will affect the following:");
    expect(output.repeated.code).toBe(0);
    expect(output.repeated.stdout).toContain("No migrations needed.");
    expect(output.tables).toEqual(["account", "session", "user", "verification"]);
    return output;
  },
);
