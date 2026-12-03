import { parseSetCookieHeader } from "better-auth/cookies";
import { expect } from "vitest";

import { pinnedTestInstance } from "../../../support/assurance/upstream-test-instance";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/better-auth/src/api/routes/session-api.test.ts",
  "02b03307505bd7c7b11bbe387a3f23ebb1246630c9fa81081ee30d746f8558d5",
  "session",
  [
    "should set cookies correctly on sign in",
    "should return null when not authenticated",
    "should handle 'don't remember me' option",
    "should set cookies correctly on sign in after changing config",
    "should clear session on sign out",
    "should list sessions",
    "should revoke session",
  ],
);

for (const test of cases) {
  compatScenario(`upstream ${test.name}`, async (ctx) => {
    const fixture = await pinnedTestInstance(ctx)();
    await test.run({
      ...fixture,
      expect,
      parseSetCookieHeader,
      getDate: (span: number) => new Date(Date.now() + span),
    });
    return true;
  });
}
