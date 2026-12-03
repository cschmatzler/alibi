import { expect, test, vi } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../support/scenario";

const source = "packages/better-auth/src/context/create-context.test.ts";
const digest = "ab989b8691952baaf36468a387164b8e591066eb604ae61e9c15aa3fbdf180ca";

async function observeStartup(ctx: ScenarioContext, options: object) {
  const result = await ctx.rawRequest({
    method: "POST",
    path: "/api/auth/__test/context-defaults",
    json: [options],
  });
  expect(result.status).toBe(200);
  expect(result.body).toBeInstanceOf(Array);
  expect(result.body).toHaveLength(1);
  return (result.body as unknown[])[0];
}

if (process.env.COMPAT_ASSURANCE_FIXTURE_ENVIRONMENT === "trusted-origins") {
  compatScenario("startup appends environment origins after configured origins", async (ctx) => {
    const cases = [
      ...(await selectedPinnedTests(
        source,
        digest,
        ["base context creation", "security checks"],
        ["should skip origin check in test environment by default"],
      )),
      ...(await selectedPinnedTests(
        source,
        digest,
        ["base context creation", "trusted origins - environment variables"],
        ["should include origins from BETTER_AUTH_TRUSTED_ORIGINS env"],
      )),
    ];
    await replayPinnedTests(cases, {
      initBase: (options: object) => observeStartup(ctx, options),
      expect,
      vi,
    });
    expect(
      await observeStartup(ctx, {
        baseURL: "https://local.example.test/auth",
        trustedOrigins: ["", "https://configured.example.test", "http://app1.com"],
      }),
    ).toMatchObject({
      trustedOrigins: [
        "https://local.example.test",
        "https://configured.example.test",
        "http://app1.com",
        "http://app1.com",
        "http://app2.com",
        " https://spaced.example.test",
        "https://*.trusted.example.test",
      ],
    });
  });

  compatScenario("HTTP callback checks use environment trusted origins", async (ctx) => {
    const origins = [
      ["http://app1.com", true],
      ["http://app2.com", true],
      ["https://service.trusted.example.test", true],
      ["https://spaced.example.test", false],
      ["https://independent.example.test", false],
    ] as const;
    for (const [index, [origin, allowed]] of origins.entries()) {
      const actor = ctx.actor(`environment-origin-${index}`, "dispatch-origin-required");
      const email = ctx.uniqueEmail(`environment-origin-${index}`);
      const result = await actor.client.signUp.email({
        email,
        name: "Environment Origin",
        password: "Password123!",
        callbackURL: `${origin}/finished`,
      });
      if (allowed) {
        expect(result.error).toBeNull();
        expect(result.data?.user.email).toBe(email);
      } else {
        expect(result.error).toMatchObject({ status: 403, code: "INVALID_CALLBACK_URL" });
      }
    }
  });

  compatScenario(
    "dynamic dispatch appends the environment after its request-local origins",
    async (ctx) => {
      const observed = await observeStartup(ctx, {
        directContext: {
          baseURL: {
            allowedHosts: ["auth.fixture.test", "localhost:8080"],
            fallback: "https://fallback.fixture.test/auth",
          },
          calls: [{}, { headers: { host: "auth.fixture.test" } }],
        },
      });
      const trustList = (request: boolean) => [
        "https://auth.fixture.test",
        "https://localhost:8080",
        "http://localhost:8080",
        "https://fallback.fixture.test",
        "https://configured.fixture.test",
        request ? "https://request.fixture.test" : "https://initial.fixture.test",
        "http://app1.com",
        "http://app2.com",
        " https://spaced.example.test",
        "https://*.trusted.example.test",
      ];
      expect(observed).toMatchObject({
        startup: { trustedOrigins: trustList(false) },
        results: [{ trustedOrigins: trustList(false) }, { trustedOrigins: trustList(true) }],
      });
    },
  );
} else {
  test.skip("trusted origin scenarios require the trusted-origins fixture mode", () => {});
}
