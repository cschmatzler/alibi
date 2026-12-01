import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

for (const [label, requiresEnvironment] of [
  ["Redis", "BETTER_AUTH_TEST_REDIS_URL"],
  ["Redis without GETDEL", "BETTER_AUTH_TEST_LEGACY_REDIS_URL"],
] as const) {
  compatScenario(
    `${label} preserves namespaced secondary storage behavior`,
    async (ctx) => {
      const query = new URLSearchParams({ scope: ctx.uniqueToken("storage") });
      if (label !== "Redis") query.set("legacy", "true");
      const expected = {
        values: ["zero", "negative", "positive"],
        rawValue: "zero",
        persistent: [true, true],
        expiring: true,
        taken: ["consume", null],
        usesExpectedGetDel: true,
        missesSkipDelete: true,
        cachesFallback: true,
        rejectsWrongType: true,
        increments: [1, 2],
        concurrentIncrements: [1, 2, 3, 4, 5, 6, 7, 8],
        keepsDeadline: true,
        invalidTtls: [true, true, true, true, true],
        invalidCounter: null,
        oversized: { rejected: true, counter: "1", ttl: -1 },
        numericSet: {
          persistent: [true, true, true],
          rejected: [true, true],
          keptDeadline: true,
          value: "expiring",
        },
        binaryReads: ["A�(�Z", "A�(�Z", null],
        deleted: null,
        listed: Array.from({ length: 160 }, (_, index) => `row-${index}`).sort(),
        cleared: true,
        emptyClearSkipsDelete: true,
        foreign: "keep",
      };
      return assertExactJsonModel(expected, async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/redis-storage?${query}`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      });
    },
    [],
    30_000,
    { requiresEnvironment },
  );
}
