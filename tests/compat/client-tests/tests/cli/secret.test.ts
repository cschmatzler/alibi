import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

compatScenario(
  "the CLI prints one new script-ready secret and writes its help to stderr",
  async (ctx) => {
    return assertExactJsonModel({ formatted: true, hint: true, unique: true }, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/cli-secret`);
      expect(response.status).toBe(200);
      return response;
    });
  },
  [],
  60_000,
);
