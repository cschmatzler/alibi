import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "the adapter transaction suite checks rollback and skips unavailable transactions",
  async (ctx) => {
    const migration = ["migration"];
    const cleanup = ["cleanup", 0];
    return assertExactJsonModel(
      {
        enabled: [
          migration,
          cleanup,
          migration,
          ["generate", "fixture-1"],
          ["generate", "fixture-2"],
          cleanup,
          cleanup,
        ],
        disabled: [migration, cleanup, migration, cleanup],
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/adapter-transactions`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  },
  [],
  60_000,
);
