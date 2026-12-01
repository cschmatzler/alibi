import * as upstream from "@better-auth/core/utils/ip";
import { expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

type Probe =
  | { operation: "valid"; value: string }
  | { operation: "normalize"; value: string; prefix?: number }
  | { operation: "header"; value: string; prefix?: number; trustedProxies: string[] }
  | { operation: "invalidProxies"; entries: string[] }
  | { operation: "rateKey"; ip: string; path: string };

function bindings(observe: (probe: Probe) => unknown, assertions: typeof expect) {
  return {
    expect: assertions,
    isValidIP: (value: string) => observe({ operation: "valid", value }) as boolean,
    normalizeIP: (value: string, options?: { ipv6Subnet?: number }) =>
      observe({ operation: "normalize", value, prefix: options?.ipv6Subnet }) as string,
    getIPFromHeader: (value: string, options?: { ipv6Subnet?: number; trustedProxies?: string[] }) =>
      observe({
        operation: "header", value, prefix: options?.ipv6Subnet,
        trustedProxies: options?.trustedProxies ?? [],
      }) as string | null,
    findInvalidTrustedProxies: (entries: string[]) =>
      observe({ operation: "invalidProxies", entries }) as string[],
    createRateLimitKey: (ip: string, path: string) =>
      observe({ operation: "rateKey", ip, path }) as string,
  };
}

const suite = await pinnedPureTests(
  "packages/core/src/utils/ip.test.ts",
  "3b60a79296161db792c2e90f8c54e646a3aced46e69a12ab522f3254796adcf5",
  { "./ip": ["createRateLimitKey", "findInvalidTrustedProxies", "getIPFromHeader", "isValidIP", "normalizeIP"] },
);

const ignore: typeof expect = new Proxy((() => ignore) as unknown as typeof expect, { get: () => ignore });
const probes = new Map<string, Probe>();
suite.run(bindings((probe) => {
  probes.set(JSON.stringify(probe), probe);
  switch (probe.operation) {
    case "valid": return upstream.isValidIP(probe.value);
    case "normalize": return upstream.normalizeIP(probe.value, { ipv6Subnet: probe.prefix });
    case "header": return upstream.getIPFromHeader(probe.value, {
      ipv6Subnet: probe.prefix, trustedProxies: probe.trustedProxies,
    });
    case "invalidProxies": return upstream.findInvalidTrustedProxies(probe.entries);
    case "rateKey": return upstream.createRateLimitKey(probe.ip, probe.path);
  }
}, ignore), { record: false });

compatScenario("the pinned IP and proxy assertions pass for both runtimes", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/ip-utilities`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify([...probes.values()]),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as unknown[];
  expect(observations).toHaveLength(probes.size);
  const observed = new Map([...probes.keys()].map((key, index) => [key, observations[index]]));
  suite.run(bindings((probe) => {
    const key = JSON.stringify(probe);
    if (!observed.has(key)) throw new Error(`The pinned IP case did not request ${key}`);
    return observed.get(key);
  }, expect));
  return observations;
});
