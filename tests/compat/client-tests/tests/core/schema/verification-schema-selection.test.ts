import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario(
  "verification schema follows the storage mode and preserves existing tables",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/__test/verification-storage-schema",
      method: "POST",
    });
    expect(response.status).toBe(200);
    const physical = ["verification", "verification_identifier_idx"];
    expect(response.body).toEqual({
      primary: physical,
      cacheOnly: [],
      mixed: physical,
      retained: physical,
      retainedValue: "value",
    });
  },
);
