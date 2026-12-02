import { beforeAll, expect } from "vitest";

import {
  type BaseUrlProbe,
  type DynamicBase,
  publishedBaseUrlUtilities,
} from "../../../../reference-server/fixtures/base-url-utilities";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suite = await pinnedPureTests(
  "packages/better-auth/src/utils/url.test.ts",
  "bc265caa3431027f94428e21f038601d2c1aa8cd20f2a6477284e5f52f4e50d9",
  {
    "./url": [
      "getBaseURL",
      "getHostFromSource",
      "getProtocolFromSource",
      "isDynamicBaseURLConfig",
      "matchesHostPattern",
      "resolveBaseURL",
      "resolveDynamicBaseURL",
      "trimTrailingSlashes",
    ],
  },
  [],
  (parts) =>
    // Rust accepts typed config. Node also rejects a NUL before Better Auth sees the request.
    parts[0] !== "isDynamicBaseURLConfig" &&
    parts.at(-1) !== "should reject null bytes in X-Forwarded-Host",
);

function encodeRequest(request: Request) {
  return { url: request.url, headers: [...request.headers] };
}

function bindings(raw: (probe: BaseUrlProbe) => unknown) {
  const observe = (probe: BaseUrlProbe) => {
    const result = raw(probe);
    if (result && typeof result === "object" && "error" in result) {
      throw new Error(String(result.error));
    }
    return result;
  };
  return {
    expect,
    trimTrailingSlashes: (value: string) => observe({ operation: "trim", value }),
    matchesHostPattern: (host: string, pattern: string) =>
      observe({ operation: "matches", host, pattern }),
    getHostFromSource: (request: Request, trustProxy = false) =>
      observe({ operation: "host", source: encodeRequest(request), trustProxy }),
    getProtocolFromSource: (
      request: Request,
      protocol?: DynamicBase["protocol"],
      trustProxy = false,
    ) => observe({ operation: "protocol", source: encodeRequest(request), protocol, trustProxy }),
    resolveDynamicBaseURL: (
      config: DynamicBase,
      request: Request,
      path: string,
      trustProxy = false,
    ) =>
      observe({ operation: "dynamic", config, source: encodeRequest(request), path, trustProxy }),
    getBaseURL: (
      config?: string,
      path?: string,
      request?: Request,
      loadEnv?: boolean,
      trustProxy = false,
    ) =>
      observe({
        operation: "static",
        config,
        path,
        source: request && encodeRequest(request),
        loadEnv,
        trustProxy,
      }),
    resolveBaseURL: (
      config: string | DynamicBase | undefined,
      path: string,
      request?: Request,
      loadEnv?: boolean,
      trustProxy = false,
    ) =>
      observe({
        operation: "resolve",
        config,
        path,
        source: request && encodeRequest(request),
        loadEnv,
        trustProxy,
      }),
  };
}

type Observation = string | boolean | null | { error: string };
const probes = new Map<string, { probe: BaseUrlProbe; expected: Observation }>();
const invalidForwardedHosts = ["fixture.example:99999", "[:::]:3000"];

beforeAll(async () => {
  const published = await publishedBaseUrlUtilities();
  const collect = (probe: BaseUrlProbe) => {
    const expected = published(probe);
    probes.set(JSON.stringify(probe), { probe, expected });
    return expected;
  };
  for (const host of invalidForwardedHosts) {
    collect({
      operation: "static",
      source: {
        url: "http://localhost:3000/test",
        headers: [
          ["x-forwarded-host", host],
          ["x-forwarded-proto", "https"],
        ],
      },
      trustProxy: true,
      loadEnv: false,
    });
  }
  collect({
    operation: "resolve",
    config: { allowedHosts: ["fixture.example"], fallback: "https://fallback.example/mounted/" },
    path: "/ignored",
    loadEnv: false,
    trustProxy: false,
  });
  suite.run(bindings(collect), { record: false });
});

compatScenario("the pinned base URL resolution assertions pass for both runtimes", async (ctx) => {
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
  )) as Observation[];
  expect(results.slice(0, invalidForwardedHosts.length + 1)).toEqual([
    "http://localhost:3000/api/auth",
    "http://localhost:3000/api/auth",
    "https://fallback.example/mounted/",
  ]);
  const byInput = new Map([...probes.keys()].map((key, index) => [key, results[index]]));
  suite.run(
    bindings((probe) => {
      const key = JSON.stringify(probe);
      if (!byInput.has(key)) throw new Error("Missing batched base URL observation");
      return byInput.get(key);
    }),
  );
  return results;
});
