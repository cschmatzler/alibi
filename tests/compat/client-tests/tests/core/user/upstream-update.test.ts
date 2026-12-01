import { expect } from "vitest";

import { pinnedTestInstance } from "../../../support/assurance/upstream-test-instance";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/better-auth/src/api/routes/update-user.test.ts",
  "1bed425ba51ca306a09738cc88f3042c08e7fa99902c5359f3fe46c76c190055",
  "updateUser",
  [
    "should update the user's name",
    "should unset image",
    "should update the user's password",
    "should not update password if current password is wrong",
    "should revoke other sessions",
  ],
);

for (const test of cases) {
  compatScenario(`upstream ${test.name}`, async (ctx) => {
    await test.run({ expect, getTestInstance: pinnedTestInstance(ctx) });
    return true;
  });
}
