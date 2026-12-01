import { expect } from "vitest";

import { pinnedTestInstance } from "../../../support/assurance/upstream-test-instance";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/better-auth/src/api/routes/account.test.ts",
  "d41accca62255c6e02ef9082102ee2fe4844a6a9feb04ae77c2650efc3d8ca44",
  "account selector validation",
  [
    "rejects requests that provide both account selectors over HTTP",
    "rejects requests that omit an account selector over HTTP",
  ],
);

for (const test of cases) {
  compatScenario(
    `upstream ${test.name}`,
    async (ctx) => {
      const { auth, signInWithTestUser } = await pinnedTestInstance(ctx)();
      const { headers } = await signInWithTestUser();
      const requestHeaders = () => {
        const result = new Headers(headers);
        result.set("content-type", "application/json");
        return result;
      };
      await test.run({ auth, requestHeaders, expect });
      return true;
    },
    ["POST /get-access-token", "POST /refresh-token", "GET /account-info"],
  );
}
