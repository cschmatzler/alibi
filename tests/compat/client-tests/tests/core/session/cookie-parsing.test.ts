import { getChunkedCookie, parseCookies, setRequestCookie } from "better-auth/cookies";
import { beforeAll, expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const source = "packages/better-auth/src/cookies/cookies.test.ts";
const hash = "b7e9b4646b6b95d201789c79742896545dfa09c6d80b73b44a27140a3b4b0bb0";
const cases = (
  await Promise.all([
    selectedPinnedTests(source, hash, "parse cookies", [
      "should parse cookies into key-value map",
      "should securely parse the signed cookies with padding",
    ]),
    selectedPinnedTests(source, hash, "Cookie header without whitespace after semicolon", [
      "parseCookies returns each pair when separator is `;` only",
      "parseCookies tolerates mixed `;`, `; `, and `;\\t` separators",
      "getChunkedCookie reconstructs chunks across `;`-only separators",
    ]),
    selectedPinnedTests(source, hash, "parseCookies validation", [
      "returns empty map for empty header",
      "rejects names containing characters outside RFC 7230 token",
      "rejects values containing control chars, double-quote, or backslash",
      "accepts values with space and comma (real-world deviation)",
      "splits on first `=` only, preserving subsequent `=` in value",
      "rejects entries with CR/LF in raw key or value (no trim escape)",
      "strips double-quoted values per RFC 6265 §4.1.1",
    ]),
    selectedPinnedTests(source, hash, "cookie-utils setRequestCookie", [
      "writes a cookie when the header is empty",
      "preserves existing cookies and joins with `; ` per RFC 6265",
      "replaces an existing cookie of the same name rather than duplicating it",
      "ignores malformed pairs in the existing header",
      "percent-encodes reserved cookie-octet bytes when serializing",
      "treats input as semantic and percent-encodes literal double-quotes",
    ]),
  ])
).flat();

type Probe =
  | { operation: "parse"; header: string }
  | { operation: "chunked"; header: string | null; name: string }
  | { operation: "set"; header: string | null; name: string; value: string };
type Result = [string, string][] | string | null;
const probes = new Map<string, { probe: Probe; result: Result }>();

const name = "better-auth.session_data";
const chunked = (header: string): Probe => ({ operation: "chunked", header, name });
const extraCases: { probe: Probe; result: Result }[] = [
  {
    probe: { operation: "set", header: "existing=a", name: "bad name", value: "b" } as const,
    result: "existing=a",
  },
  { probe: { operation: "parse", header: "a=" } as const, result: [["a", ""]] },
  {
    probe: { operation: "parse", header: "a=%2F; b=%2F%zz" } as const,
    result: [
      ["a", "/"],
      ["b", "%2F%zz"],
    ],
  },
  { probe: chunked(`${name}=base%2Fvalue%zz`), result: "base%2Fvalue%zz" },
  { probe: chunked(`${name}=base%2Fvalue%`), result: "base%2Fvalue%" },
  { probe: chunked(`${name}=base%2Fvalue%FF`), result: "base%2Fvalue%FF" },
  { probe: chunked(`${name}=base%2Fvalue`), result: "base/value" },
  { probe: chunked(`${name}.0=left%2F%zz; ${name}.1=right`), result: "left%2F%zzright" },
  {
    probe: chunked(`${name}.10=ten; ${name}.2=two; ${name}.1=first; ${name}.1=latest`),
    result: "latesttwoten",
  },
  {
    probe: chunked(
      `${name}.01=noncanonical; ${name}.0junk=invalid; ${name}.-1=negative; ${name}.nested.0=nested`,
    ),
    result: null,
  },
];

type ChunkContext = Parameters<typeof getChunkedCookie>[0];
function chunkProbe(context: ChunkContext, name: string): Probe {
  return { operation: "chunked", header: context.headers?.get("cookie") ?? null, name };
}
function setProbe(headers: Headers, name: string, value: string): Probe {
  return { operation: "set", header: headers.get("cookie"), name, value };
}

beforeAll(async () => {
  function record(probe: Probe, result: Result) {
    probes.set(JSON.stringify(probe), { probe, result });
  }
  for (const test of cases) {
    await test.run(
      {
        expect,
        parseCookies(header: string) {
          const result = parseCookies(header);
          record({ operation: "parse", header }, [...result]);
          return result;
        },
        getChunkedCookie(context: ChunkContext, cookieName: string) {
          const result = getChunkedCookie(context, cookieName);
          record(chunkProbe(context, cookieName), result);
          return result;
        },
        setRequestCookie(headers: Headers, name: string, value: string) {
          const probe = setProbe(headers, name, value);
          setRequestCookie(headers, name, value);
          record(probe, headers.get("cookie"));
        },
      },
      { record: false },
    );
  }
  for (const { probe, result } of extraCases) record(probe, result);
});

compatScenario(
  "pinned cookie parsing and chunk reconstruction match both runtimes",
  async (ctx) => {
    const result = await ctx.rawRequest({
      path: "/api/auth/__test/cookie-utilities",
      method: "POST",
      json: [...probes.values()].map(({ probe }) => probe),
      expectedJson: [...probes.values()].map(({ result }) => result),
    });
    expect(result.status).toBe(200);
    const results = result.body as Result[];
    expect(results).toHaveLength(probes.size);
    const observations = new Map([...probes.keys()].map((key, index) => [key, results[index]!]));
    function observed(probe: Probe) {
      const key = JSON.stringify(probe);
      if (!observations.has(key)) throw new Error(`The pinned cookie case did not request ${key}`);
      return observations.get(key)!;
    }
    for (const test of cases) {
      await test.run({
        expect,
        parseCookies: (header: string) =>
          new Map(observed({ operation: "parse", header }) as [string, string][]),
        getChunkedCookie: (context: ChunkContext, cookieName: string) =>
          observed(chunkProbe(context, cookieName)),
        setRequestCookie(headers: Headers, name: string, value: string) {
          const valueAfterSet = observed(setProbe(headers, name, value));
          if (typeof valueAfterSet !== "string") throw new Error("Missing Cookie header");
          headers.set("cookie", valueAfterSet);
        },
      });
    }
    for (const { probe, result } of extraCases) expect(observed(probe)).toEqual(result);
    return results;
  },
);
