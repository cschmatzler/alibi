import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { authProfilePath, type FixtureProfile } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const source = "packages/better-auth/src/api/rate-limiter/rate-limiter.test.ts";
const digest = "57bc38a610e86879d66e4ada35c208076b5f88c84528f95f933114aefd4ceb4a";

const responseCase = await selectedPinnedTests(source, digest, "rate-limiter", [
  "should send JSON content type for rate limit responses",
]);
const builtinCases = await selectedPinnedTests(source, digest, "rate-limiter", [
  "should return 429 after 3 request for sign-in",
  "should rate limit based on the path",
  "non-special-rules limits",
  "query params should be ignored",
]);
const customCases = await selectedPinnedTests(source, digest, "should work with custom rules", [
  "should use custom rules",
  "should use default rules if custom rules are not defined",
  "should not rate limit if custom rule is false",
]);

compatScenario(
  "upstream rate limiter returns the JSON quota response and retry header",
  async (ctx) => {
    const profile = "rate-limit-pinned-one";
    const actor = ctx.actor("upstream-rate-response", profile);
    await responseCase[0]!.run({
      expect,
      getTestInstance: async () => ({
        auth: {
          handler(request: Request) {
            const { pathname, search } = new URL(request.url);
            const endpoint = pathname.slice("/api/auth".length);
            return actor.fetch(`${ctx.baseURL}${authProfilePath(profile)}${endpoint}${search}`, {
              method: request.method,
              headers: request.headers,
              credentials: "omit",
            });
          },
        },
      }),
    });
  },
);

async function runClientCases(
  ctx: ScenarioContext,
  profile: FixtureProfile,
  cases: Awaited<ReturnType<typeof selectedPinnedTests>>,
  ip: string,
) {
  const actor = ctx.actor("upstream-rate-client", profile);
  const client = createAuthClient({
    baseURL: ctx.baseURL + authProfilePath(profile),
    fetchOptions: {
      customFetchImpl(input, init) {
        const headers = new Headers(init?.headers);
        if (!headers.has("x-forwarded-for")) headers.set("x-forwarded-for", ip);
        return actor.fetch(input, { ...init, headers, credentials: "omit" });
      },
    },
  });
  const testUser = { email: "test@test.com", password: "test123456", name: "test user" };
  const seed = await client.signUp.email({
    ...testUser,
    fetchOptions: { headers: { "x-forwarded-for": "192.0.2.219" } },
  });
  expect(seed.error).toBeNull();
  // Use a reproducible sequence for the full requests recorded on both sides.
  let draw = 0;
  const math: Math = Object.create(Math, { random: { value: () => ++draw / 100 } });
  for (const test of cases) {
    await test.run({ client, expect, testUser, Math: math });
  }
}

compatScenario(
  "upstream built-in rate rules enforce method paths and ignore the query",
  async (ctx) => {
    await runClientCases(ctx, "rate-limit-pinned-default", builtinCases, "192.0.2.217");
  },
);

compatScenario(
  "upstream custom rate rules apply wildcard, exact, and disabled quotas",
  async (ctx) => {
    await runClientCases(ctx, "rate-limit-pinned-custom", customCases, "192.0.2.218");
  },
);
