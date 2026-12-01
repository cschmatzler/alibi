import { readFile } from "node:fs/promises";

import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "adapter suites group migrations, honor skips, and clean up rows at the published boundaries",
  async (ctx) => {
    const expected = JSON.parse(
      await readFile(new URL("../../../../fixtures/adapter-suite.json", import.meta.url), "utf8"),
    );
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/adapter-suite`);
      expect(response.status).toBe(200);
      return response;
    });
  },
  [],
  60_000,
);
