import { expect } from "vitest";

import diagnostics from "../../../../fixtures/secondary-storage-diagnostics.json" with { type: "json" };
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "secondary storage keeps diagnostics after redacting command arguments",
  async (ctx) => {
    const expected = Object.fromEntries(diagnostics.map(({ name, expected }) => [name, expected]));
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/redis-storage/diagnostics`);
      expect(response.status).toBe(200);
      return response;
    });
  },
);
