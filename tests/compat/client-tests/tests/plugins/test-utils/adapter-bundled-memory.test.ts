import { expect } from "vitest";

import {
  adapterCallbackReceipt,
  adapterCallbackScenario,
} from "../../../../reference-server/fixtures/adapter-callbacks";
import { recordAdapterCallbacks } from "../../../support/assurance/evidence";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  adapterCallbackScenario,
  async (ctx) => {
    const verifyCallbacks = process.env.COMPAT_ASSURANCE_ADAPTER_CALLBACKS === "1";
    const result = await assertExactJsonModel(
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
        ...(verifyCallbacks && { adapterCallbacks: adapterCallbackReceipt }),
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/adapter-bundled-memory`);
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")).toBe("application/json");
        return response;
      },
    );
    if (verifyCallbacks) {
      // Record the actual host's receipt only after the complete assertion passed.
      recordAdapterCallbacks((result as { adapterCallbacks: string }).adapterCallbacks);
    }
    return result;
  },
  [],
  120_000,
);
