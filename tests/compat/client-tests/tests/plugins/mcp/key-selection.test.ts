import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "MCP requires one eligible JWKS key and ignores malformed key operation arrays",
  async (ctx) => {
    return assertExactJsonModel(
      [
        { mode: "single", status: 204, invalid: false },
        { mode: "ambiguous", status: 500, invalid: false },
        { mode: "duplicateOperations", status: 204, invalid: false },
        { mode: "malformedOperations", status: 204, invalid: false },
        { mode: "missingVerify", status: 401, invalid: true },
      ],
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/mcp-key-selection`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
);
