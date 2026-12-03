import { expect, test } from "vitest";

import { compatScenario } from "../support/scenario";

if (process.env.COMPAT_ASSURANCE_FIXTURE_ENVIRONMENT === "base-url") {
  compatScenario(
    "blank base URL selects the configured environment and keeps explicit URLs first",
    async (ctx) => {
      const result = await ctx.rawRequest({
        method: "POST",
        path: "/api/auth/__test/context-defaults",
        json: [
          { baseURL: "" },
          { baseURL: "", basePath: "/custom/auth" },
          { baseURL: "https://explicit.example.test/explicit/auth" },
        ],
      });
      expect(result.status).toBe(200);
      expect(result.body).toMatchObject([
        { baseURL: "http://localhost:5147/api/auth", trustedOrigins: ["http://localhost:5147"] },
        { baseURL: "http://localhost:5147/custom/auth", trustedOrigins: ["http://localhost:5147"] },
        {
          baseURL: "https://explicit.example.test/explicit/auth",
          trustedOrigins: ["https://explicit.example.test"],
        },
      ]);
    },
  );
} else {
  test.skip("base URL environment scenarios require the base-url fixture mode", () => {});
}
