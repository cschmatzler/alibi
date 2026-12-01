import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { pinnedClientTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const cases = await pinnedClientTests(
  "packages/better-auth/src/api/routes/error.test.ts",
  "ee5c02cf86a152c40bdf57824ed96ecfd6ccd91f31bd59bcf64386b4543bef02",
);
compatScenario(
  "the pinned error page callbacks verify the escaped description and fallback code",
  async (ctx) => {
    const seed = await ctx.actor("setup").client.signUp.email({
      email: "test@test.com",
      password: "test123456",
      name: "test user",
    });
    expect(seed.error).toBeNull();
    const transport = ctx.actor("upstream", "error-page").fetch;
    const client = createAuthClient({
      baseURL: ctx.baseURL,
      fetchOptions: {
        customFetchImpl: (input, init) => transport(input, { ...init, credentials: "omit" }),
      },
    });
    for (const test of cases) await test.run({ client, expect });
    return true;
  },
);
