import { readFile } from "node:fs/promises";

import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "adapter test fixtures generate core rows and link inserted sessions and accounts to saved users",
  async (ctx) => {
    const expected = JSON.parse(
      await readFile(
        new URL("../../../../fixtures/adapter-generated-rows.json", import.meta.url),
        "utf8",
      ),
    );
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/adapter-generated-rows`);
      expect(response.status).toBe(200);
      return response;
    });
  },
  [],
  60_000,
);
