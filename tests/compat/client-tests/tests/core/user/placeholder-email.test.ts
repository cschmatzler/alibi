import { expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suite = await pinnedPureTests(
  "packages/core/src/utils/email.test.ts",
  "85f5bbb76fc77fa6f18232f05fce3a9efd9e43f0b7f50d0ca93f621a61202ada",
  { "./email": ["createPlaceholderEmail"] },
);
const probes = [
  ["account-id", "namespace"],
  ["account-id", "first"],
  ["account-id", "second"],
  ["account-id", ""],
];

compatScenario("the pinned placeholder email assertions pass for both runtimes", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/placeholder-email`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(probes),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as ({ value: string } | { error: string })[];
  expect(observations).toHaveLength(probes.length);
  const observed = new Map(probes.map((probe, index) => [JSON.stringify(probe), observations[index]!]));
  suite.run({
    expect,
    createPlaceholderEmail({ identifier, namespace }: { identifier: string; namespace: string }) {
      const observation = observed.get(JSON.stringify([identifier, namespace]));
      if (!observation) throw new Error("The pinned email case did not request this address");
      if ("error" in observation) throw new TypeError(observation.error);
      return observation.value;
    },
  });
  return observations;
});
