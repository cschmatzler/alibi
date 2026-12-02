import { beforeAll, expect } from "vitest";

import {
  type BaseUrlProbe,
  publishedBaseUrlUtilities,
} from "../../../../reference-server/fixtures/base-url-utilities";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

type TrustedProbe = Extract<BaseUrlProbe, { operation: "trusted" }>;

const staticSuites = new Set([
  "trusted origins list support",
  "relative paths support",
  "wildcards support",
  "custom-scheme origin matching",
]);
const suite = await pinnedPureTests(
  "packages/better-auth/src/auth/trusted-origins.test.ts",
  "5ee748e27251ad6b6e5e12be7b173f4002afb973104dec5a10e7398b23cec083",
  {
    "@better-auth/core/api": ["createAuthEndpoint"],
    zod: ["* as z"],
    "../context/helpers": ["getTrustedOrigins"],
    "../test-utils": ["getTestInstance"],
  },
  [],
  (parts) =>
    staticSuites.has(parts[1] ?? "") &&
    ![
      "should always allow the app's origin (even if context is updated)",
      "should reject urls with malicious domain with wildcard trusted origins",
    ].includes(parts.at(-1) ?? ""),
  ["createAuthTestInstance"],
);

function bindings(raw: (probe: TrustedProbe) => boolean) {
  return {
    expect,
    async createAuthTestInstance(options: { trustedOrigins?: string[] } = {}) {
      return {
        async isTrustedOrigin(url: string, settings?: { allowRelativePaths: boolean }) {
          return raw({
            operation: "trusted",
            url,
            patterns: options.trustedOrigins ?? [],
            allowRelativePaths: settings?.allowRelativePaths ?? false,
          });
        },
      };
    },
  };
}

const probes = new Map<string, { probe: TrustedProbe; expected: boolean }>();
const authorities = [
  "Example.COM",
  "CAFÉ.example",
  "café.example",
  "İ.example",
  "i\u0307.example",
  "Σ.example",
  "σ.example",
  "ς.example",
  "ΟΣ.example",
  "ος.example",
  "ẞ.example",
  "ß.example",
  "😀.example",
  "x",
  "callback",
  "192.168.10.2",
  "[2001:DB8::1]",
  "192.168.attacker.example",
];

beforeAll(async () => {
  const published = await publishedBaseUrlUtilities();
  const collect = (probe: TrustedProbe) => {
    const expected = published(probe);
    if (typeof expected !== "boolean") throw new Error("Expected a trusted-origin verdict");
    probes.set(JSON.stringify(probe), { probe, expected });
    return expected;
  };
  for (const hostPattern of [...authorities, "*.example", "?.example", "??.example", "192.168.*"]) {
    for (const host of authorities) {
      for (const path of ["/cb", "/cb/child", "/cb/%2e%2e/refused", "/cb?next=/"]) {
        collect({
          operation: "trusted",
          patterns: [`myapp://${hostPattern}/cb`],
          url: `myapp://${host}${path}`,
          allowRelativePaths: false,
        });
      }
    }
  }
  await suite.runAsync(bindings(collect), { record: false });
});

compatScenario(
  "Pinned trusted-origin assertions and Unicode authority patterns match",
  async (ctx) => {
    const records = [...probes.values()];
    const results = (await assertExactJsonModel(
      records.map(({ expected }) => expected),
      async () => {
        const response = await ctx.actor().fetch("/api/auth/__test/base-url-utilities", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(records.map(({ probe }) => probe)),
        });
        expect(response.status).toBe(200);
        return response;
      },
    )) as boolean[];
    const byInput = new Map([...probes.keys()].map((key, index) => [key, results[index]!]));
    await suite.runAsync(
      bindings((probe) => {
        const outcome = byInput.get(JSON.stringify(probe));
        if (outcome === undefined) throw new Error("Missing trusted-origin observation");
        return outcome;
      }),
    );
    return results;
  },
);
