import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "five published adapter suites and Date identity comparisons pass against native memory operations",
  async (ctx) =>
    assertExactJsonModel(
      {
        generated: 1609,
        migrations: 138,
        suites: [
          { name: "normal", cases: 110, migrations: 33, groups: 7 },
          { name: "joins", cases: 109, migrations: 34, groups: 7 },
          { name: "number-id", cases: 110, migrations: 34, groups: 7 },
          { name: "uuid", cases: 112, migrations: 34, groups: 7 },
          { name: "auth-flow", cases: 7, migrations: 2, groups: 1 },
        ],
        identity: { same: true, distinct: true },
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/adapter-bundled-memory`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")).toBe("application/json");
        return response;
      },
    ),
  [],
  120_000,
);
