import { parseSetCookieHeader, setCookieToHeader } from "better-auth/cookies";
import { expect } from "vitest";

import { pinnedServerApi } from "../../../support/assurance/upstream-server-api";
import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const path = "packages/better-auth/src/api/routes/sign-in.test.ts";
const sha256 = "e3a95758b155f436a34a1192149c273c751c7765e16da78e03bcdbcee4191df1";
const cases = await selectedPinnedTests(path, sha256, "sign-in", [
  "should return a response with a set-cookie header",
  "should read the ip address and user agent from the headers",
]);

for (const test of cases) {
  compatScenario(`upstream ${test.name}`, async (ctx) => {
    const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
    const call = pinnedServerApi(ctx);
    const seeded = await call("signUpEmail", { body: testUser });
    expect(seeded).toHaveProperty("user.email", testUser.email);
    await test.run({
      auth: {
        api: {
          signInEmail: (options: Parameters<typeof call>[1]) => call("signInEmail", options),
          getSession: (options: Parameters<typeof call>[1]) => call("getSession", options),
        },
      },
      expect,
      testUser,
      cookieSetter: setCookieToHeader,
      parseSetCookieHeader,
    });
    return true;
  });
}

const casingCases = await selectedPinnedTests(path, sha256, "email case insensitivity", [
  "should sign in with different email casing than sign-up",
  "should store email as lowercase regardless of input casing",
  "should not allow duplicate sign-ups with different email casing",
]);

for (const test of casingCases) {
  compatScenario(`upstream ${test.name}`, async (ctx) => {
    const call = pinnedServerApi(ctx);
    const getTestInstance = async () => {
      const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
      expect(await call("signUpEmail", { body: testUser })).toHaveProperty(
        "user.email",
        testUser.email,
      );
      return {
        auth: {
          api: {
            signUpEmail: (options: Parameters<typeof call>[1]) => call("signUpEmail", options),
            signInEmail: (options: Parameters<typeof call>[1]) => call("signInEmail", options),
          },
        },
      };
    };
    await test.run({ getTestInstance, expect });
    return true;
  });
}
