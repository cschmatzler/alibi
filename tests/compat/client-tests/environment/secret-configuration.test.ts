import { expect, test, vi } from "vitest";

import keys from "../../fixtures/context-secrets.json" with { type: "json" };
import { replayPinnedTests, selectedPinnedTests } from "../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../support/scenario";

const mode = process.env.COMPAT_ASSURANCE_FIXTURE_ENVIRONMENT;
const path = "packages/better-auth/src/context/create-context.test.ts";
const digest = "ab989b8691952baaf36468a387164b8e591066eb604ae61e9c15aa3fbdf180ca";
type SecretSetup = "ambient" | "empty" | "explicit" | "managed";
type SecretSelection = {
  current: keyof typeof keys;
  version: number | null;
  retained: (keyof typeof keys)[];
  legacy: keyof typeof keys | null;
};

async function initialize(ctx: ScenarioContext, setups: SecretSetup[]) {
  const result = await ctx.rawRequest({
    method: "POST",
    path: "/api/auth/__test/context-defaults",
    json: setups.map((secretSetup) => ({ secretSetup })),
  });
  expect(result.status).toBe(200);
  expect(result.body).toBeInstanceOf(Array);
  expect(result.body).toHaveLength(setups.length);
  return (result.body as { secrets: SecretSelection }[]).map(({ secrets }) => secrets);
}

if (mode === "secret-primary" || mode === "secret-legacy") {
  compatScenario(`secret selection from ${mode} respects an explicit option`, async (ctx) => {
    const expected = mode === "secret-primary" ? "primary" : "fallback";
    expect(await initialize(ctx, ["ambient", "empty", "explicit"])).toEqual(
      [expected, expected, "explicit"].map((current) => ({
        current,
        version: null,
        retained: [],
        legacy: null,
      })),
    );
    const tests = await selectedPinnedTests(
      path,
      digest,
      ["base context creation", "secret management"],
      [
        "should use options.secret as highest priority",
        mode === "secret-primary"
          ? "should use BETTER_AUTH_SECRET from env"
          : "should fallback to AUTH_SECRET env",
      ],
    );
    await replayPinnedTests(tests, {
      async initBase(options: { secret: string }) {
        expect(options.secret).toBe(keys.explicit);
        const [receipt] = await initialize(ctx, ["explicit"]);
        return { secret: keys[receipt!.current] };
      },
      getAdapter: () => undefined,
      async createAuthContext() {
        const [receipt] = await initialize(ctx, ["ambient"]);
        return { secret: keys[receipt!.current] };
      },
      expect,
      vi,
    });
  });
} else if (mode === "secret-rotation") {
  compatScenario(
    "environment key rings select a writer and retain ordered readers",
    async (ctx) => {
      const environmentKeys = { current: "rotated", version: 3, retained: ["rotated", "previous"] };
      const [ambient, empty, explicit, managed] = await initialize(ctx, [
        "ambient",
        "empty",
        "explicit",
        "managed",
      ]);
      expect(ambient).toEqual({ ...environmentKeys, legacy: "primary" });
      expect(empty).toEqual(ambient);
      expect(explicit).toEqual({ ...environmentKeys, legacy: "explicit" });
      expect(managed).toEqual({
        current: "configured",
        version: 8,
        retained: ["configured"],
        legacy: "explicit",
      });
    },
  );
} else {
  test.skip("secret environment scenarios require a secret fixture mode", () => {});
}
