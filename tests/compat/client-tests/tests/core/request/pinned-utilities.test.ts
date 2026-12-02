import * as upstreamRedirectUri from "@better-auth/core/utils/redirect-uri";
import * as upstreamUrl from "@better-auth/core/utils/url";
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

type UrlProbe =
  | { operation: "append"; input: string; pairs: [string, string][] }
  | { operation: "normalize"; input: string; basePath: string }
  | {
      operation:
        | "safeScheme"
        | "safeUri"
        | "redirectSyntax"
        | "nativePrivateUse"
        | "reverseDomainPrivateUse";
      input: string;
    };
type UrlObservation = string | boolean | { error: string };

const urls = await pinnedPureTests(
  "packages/core/src/utils/url.test.ts",
  "ad6b5f1334372921c666eb2cc5cc7203594f883d20a4060f3375b55298f7f07a",
  {
    "./url": ["appendQueryParams", "isSafeUrlScheme", "normalizePathname"],
    "./redirect-uri": [
      "isNativePrivateUseRedirectUri",
      "isReverseDomainPrivateUseRedirectUri",
      "RedirectUriSyntaxSchema",
      "SafeUrlSchema",
    ],
  },
);

function urlBindings(get: (probe: UrlProbe) => UrlObservation) {
  return {
    expect,
    appendQueryParams(input: string, params: URLSearchParams) {
      const observed = get({ operation: "append", input, pairs: [...params] });
      if (typeof observed === "object") throw new TypeError(observed.error);
      return observed;
    },
    normalizePathname: (input: string, basePath: string) =>
      get({ operation: "normalize", input, basePath }),
    isSafeUrlScheme: (input: string) => get({ operation: "safeScheme", input }),
    SafeUrlSchema: {
      safeParse: (input: string) => ({ success: get({ operation: "safeUri", input }) }),
    },
    RedirectUriSyntaxSchema: {
      safeParse: (input: string) => ({ success: get({ operation: "redirectSyntax", input }) }),
    },
    isNativePrivateUseRedirectUri: (url: URL) =>
      get({ operation: "nativePrivateUse", input: url.href }),
    isReverseDomainPrivateUseRedirectUri: (url: URL) =>
      get({ operation: "reverseDomainPrivateUse", input: url.href }),
  };
}

function referenceUrl(probe: UrlProbe): UrlObservation {
  switch (probe.operation) {
    case "append":
      try {
        return upstreamUrl.appendQueryParams(probe.input, new URLSearchParams(probe.pairs));
      } catch (error) {
        if (!(error instanceof TypeError)) throw error;
        return { error: error.message };
      }
    case "normalize":
      return upstreamUrl.normalizePathname(probe.input, probe.basePath);
    case "safeScheme":
      return upstreamUrl.isSafeUrlScheme(probe.input);
    case "safeUri":
      return upstreamRedirectUri.SafeUrlSchema.safeParse(probe.input).success;
    case "redirectSyntax":
      return upstreamRedirectUri.RedirectUriSyntaxSchema.safeParse(probe.input).success;
    case "nativePrivateUse":
      return upstreamRedirectUri.isNativePrivateUseRedirectUri(new URL(probe.input));
    case "reverseDomainPrivateUse":
      return upstreamRedirectUri.isReverseDomainPrivateUseRedirectUri(new URL(probe.input));
  }
}

const urlProbes = new Map<string, UrlProbe>();
beforeAll(() => {
  urls.run(
    urlBindings((probe) => {
      urlProbes.set(JSON.stringify(probe), probe);
      return referenceUrl(probe);
    }),
    { record: false },
  );
});

compatScenario("the pinned URL and redirect URI assertions pass for both runtimes", async (ctx) => {
  const get = await observe<UrlProbe, UrlObservation>(ctx, "url-utilities", [
    ...urlProbes.values(),
  ]);
  expect(
    get({ operation: "append", input: "/login#step2", pairs: [["error", "access denied"]] }),
  ).toBe("/login?error=access+denied#step2");
  urls.run(urlBindings(get));
});

compatScenario(
  "URL composition preserves existing query text across a generated matrix",
  async (ctx) => {
    const targets = [
      "/callback",
      "/a/../callback",
      "/café+beta",
      "https://EXAMPLE.com:443/callback",
      "https://example.com/a/../callback",
      "http://localhost:3000/callback",
      "myapp://callback",
      "com.example.app:/callback",
    ];
    const queries = [
      "",
      "?",
      "?p=%20",
      "?p=~",
      "?keep=one&",
      "?keep=one&&",
      "?p=%2f&p=two",
      "?bare",
    ];
    const fragments = ["", "#", "#Étape", "#\\part"];
    const additions: [string, string][][] = [
      [],
      [["detail", "space + * ~ ' % /"]],
      [
        ["p", "first"],
        ["p", "second"],
      ],
      [["café", "入力"]],
    ];
    const probes = targets.flatMap((target) =>
      queries.flatMap((query) =>
        fragments.flatMap((fragment) =>
          additions.map((pairs): UrlProbe => ({
            operation: "append",
            input: target + query + fragment,
            pairs,
          })),
        ),
      ),
    );
    const get = await observe<UrlProbe, UrlObservation>(ctx, "url-utilities", probes);
    for (const probe of probes)
      expect(get(probe), JSON.stringify(probe)).toEqual(referenceUrl(probe));
  },
);
