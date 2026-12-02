import * as upstream from "@better-auth/core/utils/ip";
import { expect } from "vitest";

import { pinnedPureTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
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
    getIPFromHeader: (
      value: string,
      options?: { ipv6Subnet?: number; trustedProxies?: string[] },
    ) =>
      observe({
        operation: "header",
        value,
        prefix: options?.ipv6Subnet,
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
  {
    "./ip": [
      "createRateLimitKey",
      "findInvalidTrustedProxies",
      "getIPFromHeader",
      "isValidIP",
      "normalizeIP",
    ],
  },
);

const rateCases = await selectedPinnedTests(
  "packages/better-auth/src/api/rate-limiter/rate-limiter.test.ts",
  "57bc38a610e86879d66e4ada35c208076b5f88c84528f95f933114aefd4ceb4a",
  "IPv6 address normalization and rate limiting",
  [
    "should normalize IPv6 addresses to canonical form",
    "should convert IPv4-mapped IPv6 to IPv4",
    "should support IPv6 subnet rate limiting",
    "should rate limit different IPv6 subnets separately",
    "should handle localhost IPv6 addresses",
    "should handle link-local IPv6 addresses",
    "IPv6 subnet should not affect IPv4 addresses",
  ],
);

const ignore: typeof expect = new Proxy((() => ignore) as unknown as typeof expect, {
  get: () => ignore,
});
function evaluatePinned(probe: Probe) {
  switch (probe.operation) {
    case "valid":
      return upstream.isValidIP(probe.value);
    case "normalize":
      return upstream.normalizeIP(probe.value, { ipv6Subnet: probe.prefix });
    case "header":
      return upstream.getIPFromHeader(probe.value, {
        ipv6Subnet: probe.prefix,
        trustedProxies: probe.trustedProxies,
      });
    case "invalidProxies":
      return upstream.findInvalidTrustedProxies(probe.entries);
    case "rateKey":
      return upstream.createRateLimitKey(probe.ip, probe.path);
  }
}

const mappedProbes: Probe[] = [];
for (let variant = 0; variant < 16; variant++) {
  const marker = Array.from({ length: 4 }, (_, index) => (variant & (1 << index) ? "F" : "f")).join(
    "",
  );
  for (const head of ["::", "0::", "0:0:0:0:0:", "2001:db8:0:0:0:"]) {
    for (const tail of ["c633:6407", "198.51.100.7"]) {
      const value = `${head}${marker}:${tail}`;
      for (const prefix of [undefined, 0, 32, 64, 96, 128]) {
        mappedProbes.push({ operation: "normalize", value, prefix });
      }
      for (const network of ["198.51.100.0/24", "::FFFF:0:0/96"]) {
        mappedProbes.push({
          operation: "header",
          value: `203.0.113.8, ${value}`,
          trustedProxies: [network],
        });
      }
    }
  }
}

const probes = new Map(mappedProbes.map((probe) => [JSON.stringify(probe), probe]));
const discover = bindings((probe) => {
  probes.set(JSON.stringify(probe), probe);
  return evaluatePinned(probe);
}, ignore);
suite.run(discover, { record: false });
for (const test of rateCases) await test.run(discover, { record: false });

compatScenario("the pinned IP and proxy assertions pass for both runtimes", async (ctx) => {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/ip-utilities`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify([...probes.values()]),
  });
  expect(response.status).toBe(200);
  const observations = (await response.json()) as unknown[];
  expect(observations).toHaveLength(probes.size);
  expect(observations.slice(0, mappedProbes.length)).toEqual(mappedProbes.map(evaluatePinned));
  const observed = new Map([...probes.keys()].map((key, index) => [key, observations[index]]));
  const bound = bindings((probe) => {
    const key = JSON.stringify(probe);
    if (!observed.has(key)) throw new Error(`The pinned IP case did not request ${key}`);
    return observed.get(key);
  }, expect);
  suite.run(bound);
  for (const test of rateCases) await test.run(bound);
  return observations;
});
