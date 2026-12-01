import { expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

type Observation = {
  classification: { kind: string; literal: string; canonical: string };
  loopbackHost: boolean;
  loopbackIp: boolean;
  publiclyRoutable: boolean;
};

const suite = await pinnedPureTests(
  "packages/core/src/utils/host.test.ts",
  "7dd010c947be9d946fcbd5235a2bbb0c773c0797111b793c0d4731249019c057",
  { "./host": ["classifyHost", "isLoopbackHost", "isLoopbackIP", "isPublicRoutableHost"] },
);

compatScenario("the pinned host classification assertions pass for both runtimes", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/host-classification`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(suite.inputs),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as Observation[];
  expect(observations).toHaveLength(suite.inputs.length);
  const byHost = new Map(suite.inputs.map((host, index) => [host, observations[index]!]));
  function observe(host: string) {
    const observation = byHost.get(host);
    if (!observation) throw new Error(`The pinned host case did not request ${JSON.stringify(host)}`);
    return observation;
  }
  suite.run({
    expect,
    classifyHost: (host: string) => observe(host).classification,
    isLoopbackHost: (host: string) => observe(host).loopbackHost,
    isLoopbackIP: (host: string) => observe(host).loopbackIp,
    isPublicRoutableHost: (host: string) => observe(host).publiclyRoutable,
  });
  return observations;
});
