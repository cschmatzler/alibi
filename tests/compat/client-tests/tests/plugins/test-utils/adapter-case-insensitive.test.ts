import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "the adapter case-insensitive suite verifies all twelve memory query cases and removes its fixtures",
  async (ctx) =>
    assertExactJsonModel(
      {
        generated: Array.from({ length: 18 }, (_, index) => `fixture-${index + 1}`),
        cleanups: [0, 0],
        migrations: 2,
        stats: { cases: 12, migrations: 1, groups: 1 },
        remaining: 0,
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/adapter-case-insensitive`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")).toBe("application/json");
        return response;
      },
    ),
  [],
  60_000,
);
