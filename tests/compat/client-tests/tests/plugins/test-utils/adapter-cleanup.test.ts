import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario("adapter cleanup retries only failed and deferred rows in order", async (ctx) => {
  return assertExactJsonModel(
    {
      first: { user: ["error", "later"] },
      second: {},
      third: {},
      attempts: [
        ["2", "two"],
        ["10", "ten"],
        ["4294967294", "largest-index"],
        ["user", "deleted"],
        ["user", "error"],
        ["user", "later"],
        ["4294967295", "ordinary"],
        ["organization", "other"],
        ["02", "zero-padded"],
        ["user", "error"],
        ["user", "later"],
      ],
    },
    async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/test-utils/cleanup`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    },
  );
});
