import * as upstreamIp from "@better-auth/core/utils/ip";
import { beforeAll, expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

async function observe<Input, Output>(
  ctx: ScenarioContext,
  path: string,
  inputs: Input[],
): Promise<(input: Input) => Output> {
  const response = await ctx.rawRequest({
    path: `/api/auth/__test/${path}`,
    method: "POST",
    json: inputs,
  });
  expect(response.status).toBe(200);
  const result = response.body as Output[];
  expect(result).toHaveLength(inputs.length);
  const observed = new Map(inputs.map((input, index) => [JSON.stringify(input), result[index]!]));
  return (input) => {
    const key = JSON.stringify(input);
    if (!observed.has(key)) throw new Error(`The pinned utility case did not request ${key}`);
    return observed.get(key)!;
  };
}

const hosts = await pinnedPureTests(
  "packages/core/src/utils/host.test.ts",
  "7dd010c947be9d946fcbd5235a2bbb0c773c0797111b793c0d4731249019c057",
  { "./host": ["classifyHost", "isLoopbackHost", "isLoopbackIP", "isPublicRoutableHost"] },
);

compatScenario("the pinned host classification assertions pass for both runtimes", async (ctx) => {
  const get = await observe<
    string,
    {
      classification: { kind: string; literal: string; canonical: string };
      loopbackHost: boolean;
      loopbackIp: boolean;
      publiclyRoutable: boolean;
    }
  >(ctx, "host-classification", hosts.inputs);
  hosts.run({
    expect,
    classifyHost: (input: string) => get(input).classification,
    isLoopbackHost: (input: string) => get(input).loopbackHost,
    isLoopbackIP: (input: string) => get(input).loopbackIp,
    isPublicRoutableHost: (input: string) => get(input).publiclyRoutable,
  });
});

const casing = await pinnedPureTests(
  "packages/core/src/utils/string.test.ts",
  "f23847aabff976b2dfc6b8c33d6faadca2636705abbd3f23069830415305e4d1",
  {
    "./string": [
      "capitalizeFirstLetter",
      "toCamelCase",
      "toKebabCase",
      "toPascalCase",
      "toSnakeCase",
    ],
  },
);

compatScenario("the pinned string casing assertions pass for both runtimes", async (ctx) => {
  const get = await observe<
    string,
    {
      capitalized: string;
      camel: string;
      kebab: string;
      pascal: string;
      snake: string;
    }
  >(ctx, "string-casing", casing.inputs);
  casing.run({
    expect,
    capitalizeFirstLetter: (input: string) => get(input).capitalized,
    toCamelCase: (input: string) => get(input).camel,
    toKebabCase: (input: string) => get(input).kebab,
    toPascalCase: (input: string) => get(input).pascal,
    toSnakeCase: (input: string) => get(input).snake,
  });
});

const emails = await pinnedPureTests(
  "packages/core/src/utils/email.test.ts",
  "85f5bbb76fc77fa6f18232f05fce3a9efd9e43f0b7f50d0ca93f621a61202ada",
  { "./email": ["createPlaceholderEmail"] },
);

compatScenario("the pinned placeholder email assertions pass for both runtimes", async (ctx) => {
  const probes: [string, string][] = ["namespace", "first", "second", ""].map((namespace) => [
    "account-id",
    namespace,
  ]);
  const get = await observe<[string, string], { value: string } | { error: string }>(
    ctx,
    "placeholder-email",
    probes,
  );
  expect(get(["account-id", "namespace"])).toHaveProperty("value");
  expect(get(["account-id", ""])).toHaveProperty("error");
  emails.run({
    expect,
    createPlaceholderEmail({ identifier, namespace }: { identifier: string; namespace: string }) {
      const observed = get([identifier, namespace]);
      if ("error" in observed) throw new TypeError(observed.error);
      return observed.value;
    },
  });
});

type IpProbe =
  | { operation: "valid"; value: string }
  | { operation: "normalize"; value: string; prefix?: number }
  | { operation: "header"; value: string; prefix?: number; trustedProxies: string[] }
  | { operation: "invalidProxies"; entries: string[] }
  | { operation: "rateKey"; ip: string; path: string };
type IpObservation = boolean | string | null | string[];

const ip = await pinnedPureTests(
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

function ipBindings(get: (probe: IpProbe) => IpObservation) {
  return {
    expect,
    isValidIP: (value: string) => get({ operation: "valid", value }),
    normalizeIP: (value: string, options?: { ipv6Subnet?: number }) =>
      get({ operation: "normalize", value, prefix: options?.ipv6Subnet }),
    getIPFromHeader: (
      value: string,
      options?: { ipv6Subnet?: number; trustedProxies?: string[] },
    ) =>
      get({
        operation: "header",
        value,
        prefix: options?.ipv6Subnet,
        trustedProxies: options?.trustedProxies ?? [],
      }),
    findInvalidTrustedProxies: (entries: string[]) => get({ operation: "invalidProxies", entries }),
    createRateLimitKey: (ip: string, path: string) => get({ operation: "rateKey", ip, path }),
  };
}

const ipProbes = new Map<string, IpProbe>();
beforeAll(() => {
  // Discover the exact argument tuples outside the differential coverage window.
  ip.run(
    ipBindings((probe) => {
      ipProbes.set(JSON.stringify(probe), probe);
      switch (probe.operation) {
        case "valid":
          return upstreamIp.isValidIP(probe.value);
        case "normalize":
          return upstreamIp.normalizeIP(probe.value, { ipv6Subnet: probe.prefix });
        case "header":
          return upstreamIp.getIPFromHeader(probe.value, {
            ipv6Subnet: probe.prefix,
            trustedProxies: probe.trustedProxies,
          });
        case "invalidProxies":
          return upstreamIp.findInvalidTrustedProxies(probe.entries);
        case "rateKey":
          return upstreamIp.createRateLimitKey(probe.ip, probe.path);
      }
    }),
    { record: false },
  );
});

compatScenario("the pinned IP utility assertions pass for both runtimes", async (ctx) => {
  const get = await observe<IpProbe, IpObservation>(ctx, "ip-utilities", [...ipProbes.values()]);
  ip.run(ipBindings(get));
});
