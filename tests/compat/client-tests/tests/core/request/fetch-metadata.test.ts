import { expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suite = await pinnedPureTests(
  "packages/core/src/utils/fetch-metadata.test.ts",
  "c565ac62e564df3b9f21ca8ec05df22dc7dc6b012c5ac03cd708a54c9834d3bf",
  { "./fetch-metadata": ["isBrowserFetchRequest"] },
);
const probes = [
  [["sec-fetch-mode", "cors"]],
  [["sec-fetch-mode", "navigate"]],
  null,
  [["sec-fetch-mode", "cors"], ["Sec-Fetch-Mode", "cors"]],
  [["sec-fetch-mode", "  cors "]],
  [["sec-fetch-mode", "CORS"]],
];

compatScenario("the pinned browser Fetch Metadata cases pass for both runtimes", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/fetch-metadata`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(probes),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as boolean[];
  expect(observations).toHaveLength(probes.length);
  expect(observations.slice(3)).toEqual([false, true, false]);
  const observed = new Map(probes.map((probe, index) => [JSON.stringify(probe), observations[index]!]));
  suite.run({
    expect,
    isBrowserFetchRequest(headers?: Headers) {
      const pairs: [string, string][] = [];
      headers?.forEach((value, name) => pairs.push([name, value]));
      const state = observed.get(JSON.stringify(headers ? pairs : null));
      if (state === undefined) throw new Error("The pinned Fetch Metadata case did not request these headers");
      return state;
    },
  });
  return observations;
});
