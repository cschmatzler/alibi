import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario("Request state spans endpoint hooks and isolates concurrent calls", async (ctx) => {
  const receipt = (count: number) => ({
    body: { count, afterYield: count, independent: 70 },
    counter: String(count + 10),
  });
  const result = await ctx.rawRequest({
    path: "/api/auth/__test/request-state",
    expectedJson: {
      outside: false,
      missing: true,
      reused: {
        first: receipt(6),
        nested: receipt(1),
        second: receipt(117),
        restored: true,
        detached: 228,
      },
      direct: receipt(1),
      http: [receipt(1), receipt(1)],
      after: false,
      initializations: 4,
    },
  });
  expect(result.status).toBe(200);
});
