import { beforeAll, expect } from "vitest";

import {
  type ClockInput,
  type OAuthRequestProbe,
  publishedOAuthRequestValues,
} from "../../../../reference-server/fixtures/oauth-request-values";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suites = await Promise.all([
  pinnedPureTests(
    "packages/oauth-provider/src/utils/query-serialization.test.ts",
    "3dd6d3af428a7b657de3494c9b0eb675ae968f77e37e4aad0c28979748dd12ba",
    {
      "./index": [
        "getSignedQueryIssuedAt",
        "isSessionFreshForSignedQuery",
        "removeMaxAgeFromQuery",
        "removePromptFromQuery",
        "searchParamsToQuery",
        "signedQueryIssuedAtParam",
      ],
    },
  ),
  pinnedPureTests(
    "packages/oauth-provider/src/utils/timestamps.test.ts",
    "7af4247555e5c3fae78a74c8741729db82d50798bbdcb43b23e06f195104a7db",
    { "./index": ["normalizeTimestampValue", "resolveSessionAuthTime"] },
  ),
]);

function clockValue(value: unknown): ClockInput {
  if (value === undefined) return { kind: "undefined" };
  if (value instanceof Date) return { kind: "date", millis: value.getTime() };
  if (typeof value === "number" && Number.isNaN(value)) return { kind: "nan" };
  return { kind: "json", value };
}

function date(raw: unknown) {
  if (raw === "invalid-date") return new Date(NaN);
  return typeof raw === "number" ? new Date(raw) : undefined;
}

function bindings(observe: (probe: OAuthRequestProbe) => unknown) {
  return {
    expect,
    signedQueryIssuedAtParam: "ba_iat",
    getSignedQueryIssuedAt: (query: string) =>
      date(observe({ operation: "issuedAt", query })) ?? null,
    isSessionFreshForSignedQuery: (value: unknown, issuedAt?: Date) =>
      observe({
        operation: "fresh",
        value: clockValue(value),
        issuedAt: issuedAt?.getTime() ?? null,
      }),
    searchParamsToQuery: (params: URLSearchParams) =>
      observe({ operation: "query", pairs: [...params] }),
    removePromptFromQuery: (params: URLSearchParams, prompt: string) =>
      new URLSearchParams(
        observe({ operation: "removePrompt", pairs: [...params], prompt }) as [string, string][],
      ),
    removeMaxAgeFromQuery: (params: URLSearchParams) =>
      new URLSearchParams(
        observe({ operation: "removeMaxAge", pairs: [...params] }) as [string, string][],
      ),
    normalizeTimestampValue: (value: unknown) =>
      date(observe({ operation: "normalize", value: clockValue(value) })),
    resolveSessionAuthTime: (value: unknown) =>
      date(observe({ operation: "authTime", value: clockValue(value) })),
  };
}

const pending = new Map<string, OAuthRequestProbe>();
const duplicatePrompt: OAuthRequestProbe = {
  operation: "removePrompt",
  pairs: [
    ...new URLSearchParams("prompt=login+login+consent&resource=one&prompt=none&resource=two"),
  ],
  prompt: "login",
};
const duplicateMaxAge: OAuthRequestProbe = {
  operation: "removeMaxAge",
  pairs: [...new URLSearchParams("max_age=0&resource=one&max_age=15&resource=two")],
};
const zeroIssuedAt: OAuthRequestProbe = { operation: "issuedAt", query: "ba_iat=0" };
const invalidIssuedAt: OAuthRequestProbe = {
  operation: "issuedAt",
  query: "ba_iat=9000000000000000",
};

beforeAll(async () => {
  const published = await publishedOAuthRequestValues();
  const collect = (probe: OAuthRequestProbe) => {
    pending.set(JSON.stringify(probe), probe);
    return published(probe);
  };
  collect(duplicatePrompt);
  collect(duplicateMaxAge);
  collect(zeroIssuedAt);
  collect(invalidIssuedAt);
  for (const suite of suites) suite.run(bindings(collect), { record: false });
});

compatScenario(
  "the pinned OAuth continuation and clock assertions pass for both runtimes",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/oauth-request-values",
      method: "POST",
      json: [...pending.values()],
    });
    expect(response.status).toBe(200);
    const observed = response.body as unknown[];
    expect(observed).toHaveLength(pending.size);
    const byInput = new Map([...pending.keys()].map((key, index) => [key, observed[index]]));
    const observe = (probe: OAuthRequestProbe) => {
      const key = JSON.stringify(probe);
      if (!byInput.has(key)) throw new Error("Missing batched OAuth request observation");
      return byInput.get(key);
    };
    expect(observe(duplicatePrompt)).toEqual([
      ["prompt", "login consent"],
      ["resource", "one"],
      ["resource", "two"],
    ]);
    expect(observe(duplicateMaxAge)).toEqual([
      ["resource", "one"],
      ["resource", "two"],
    ]);
    expect(observe(zeroIssuedAt)).toBeNull();
    expect(observe(invalidIssuedAt)).toBe("invalid-date");
    for (const suite of suites) suite.run(bindings(observe));
    return observed;
  },
);

const basicCredentials = await pinnedPureTests(
  "packages/core/src/oauth2/basic-credentials.test.ts",
  "9f202118cd9a6e85f5133624e2b226ad2ba42593de5ac688516d7d70dd026ecb",
  { "./basic-credentials": ["encodeBasicCredentials", "decodeBasicCredentials"] },
);

type BasicProbe = Extract<OAuthRequestProbe, { operation: "encodeBasic" | "decodeBasic" }>;
type BasicObservation = string | { clientId: string; clientSecret: string } | { error: string };

function basicBindings(observe: (probe: BasicProbe) => unknown) {
  return {
    expect,
    encodeBasicCredentials: (id: string, secret: string) =>
      observe({ operation: "encodeBasic", id, secret }) as string,
    decodeBasicCredentials(header: string) {
      const result = observe({ operation: "decodeBasic", header }) as
        | { clientId: string; clientSecret: string }
        | { error: string };
      if ("error" in result) throw new Error(result.error);
      return result;
    },
  };
}

const basicProbes = new Map<string, { probe: BasicProbe; expected: BasicObservation }>();
const basicEdgeCases = ["Basic YTpi=\n", "Basic YTpi=‑", "Basic ×", "Basic 77u/YTpi"] as const;

beforeAll(async () => {
  const published = await publishedOAuthRequestValues();
  const collect = (probe: BasicProbe) => {
    const expected = published(probe) as BasicObservation;
    basicProbes.set(JSON.stringify(probe), { probe, expected });
    return expected;
  };
  for (const header of basicEdgeCases) collect({ operation: "decodeBasic", header });
  basicCredentials.run(basicBindings(collect), { record: false });
});

compatScenario("the pinned Basic credential assertions pass for both runtimes", async (ctx) => {
  const records = [...basicProbes.values()];
  const results = (await assertExactJsonModel(
    records.map(({ expected }) => expected),
    async () => {
      const response = await ctx.actor().fetch("/api/auth/__test/oauth-request-values", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(records.map(({ probe }) => probe)),
      });
      expect(response.status).toBe(200);
      return response;
    },
  )) as BasicObservation[];
  const observations = new Map([...basicProbes.keys()].map((key, index) => [key, results[index]]));
  const observe = (probe: BasicProbe) => {
    const key = JSON.stringify(probe);
    if (!observations.has(key)) throw new Error("Missing batched Basic credential observation");
    return observations.get(key);
  };
  basicCredentials.run(basicBindings(observe));
  return results;
});
