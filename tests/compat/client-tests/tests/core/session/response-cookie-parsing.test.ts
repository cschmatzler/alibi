import { applySetCookies, parseSetCookieHeader, toCookieOptions } from "better-auth/cookies";
import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const source = "packages/better-auth/src/cookies/cookies.test.ts";
const hash = "b7e9b4646b6b95d201789c79742896545dfa09c6d80b73b44a27140a3b4b0bb0";
const pinnedTests = (
  await Promise.all([
    selectedPinnedTests(source, hash, "cookie-utils parseSetCookieHeader", [
      "handles Expires with commas and multiple cookies",
      "decodes URI-encoded cookie values",
      "handles cookie with Expires followed by cookie without Expires",
      "handles Expires when cookie value contains gmt substring",
      "handles non-standard Expires=0",
      "handles RFC 850 date format",
      "handles asctime date format (no comma in date)",
      "handles mixed cookies with and without Expires",
      "parses partitioned as a boolean cookie attribute",
      "converts parsed cookie attributes into cookie options",
    ]),
    selectedPinnedTests(source, hash, "applySetCookies", [
      "merges into empty Cookie header",
      "strips Set-Cookie attributes (only name=value lands)",
      "merges multiple Set-Cookie values",
      "last-wins on duplicate cookie name (existing + new)",
      "re-encodes Set-Cookie values containing reserved bytes on wire join",
      "strips RFC 6265 quoted-string wrapping from Set-Cookie values",
    ]),
  ])
).flat();

type Probe =
  | { operation: "setCookieDetails"; header: string }
  | { operation: "mergeSetCookies"; header: string | null; values: string[] };
type Fields = Record<string, string | number | boolean | null>;
type Details = [string, Fields, Fields][];

const detailProbe = (header: string): Probe => ({ operation: "setCookieDetails", header });
const mergeProbe = (headers: Headers, values: Iterable<string>): Probe => ({
  operation: "mergeSetCookies",
  header: headers.get("cookie"),
  values: [...values],
});

function withDates(attributes: Fields) {
  const values: Record<string, string | number | boolean | null | Date> = { ...attributes };
  if ("expires" in values) {
    values.expires = new Date(typeof values.expires === "number" ? values.expires : NaN);
  }
  return values;
}

compatScenario(
  "pinned Set-Cookie interpretation and request merges match both runtimes",
  async (ctx) => {
    const probes = new Map<string, { probe: Probe; result: Details | string | null }>();
    function record(probe: Probe, result: Details | string | null) {
      probes.set(JSON.stringify(probe), { probe, result });
    }
    function serializedFields(fields: object): Fields {
      const entries = Object.entries(fields).map(([name, value]) => {
        if (!(value instanceof Date)) return [name, value] as const;
        const timestamp = value.getTime();
        return [name, Number.isNaN(timestamp) ? null : timestamp] as const;
      });
      return Object.fromEntries(entries.filter(([, value]) => value !== undefined));
    }
    for (const test of pinnedTests) {
      await test.run(
        {
          expect,
          toCookieOptions,
          parseSetCookieHeader(header: string) {
            const parsed = parseSetCookieHeader(header);
            record(
              detailProbe(header),
              [...parsed].map(([name, attrs]) => [
                name,
                serializedFields(attrs),
                serializedFields(toCookieOptions(attrs)),
              ]),
            );
            return parsed;
          },
          applySetCookies(headers: Headers, values: string[]) {
            const probe = mergeProbe(headers, values);
            applySetCookies(headers, values);
            record(probe, headers.get("cookie"));
          },
        },
        { record: false },
      );
    }
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/cookie-utilities",
      method: "POST",
      json: [...probes.values()].map(({ probe }) => probe),
      expectedJson: [...probes.values()].map(({ result }) => result),
    });
    const result = response.body as (Details | string)[];
    expect(response.status).toBe(200);
    expect(result).toHaveLength(probes.size);
    const responses = new Map([...probes.keys()].map((key, index) => [key, result[index]!]));
    const read = (probe: Probe) => {
      const key = JSON.stringify(probe);
      if (!responses.has(key)) throw new Error(`The pinned cookie case did not request ${key}`);
      return responses.get(key)!;
    };
    const cookieOptions = new WeakMap<object, ReturnType<typeof withDates>>();
    for (const test of pinnedTests) {
      await test.run({
        expect,
        parseSetCookieHeader(header: string) {
          const cookies = read(detailProbe(header)) as Details;
          return new Map(
            cookies.map(([name, attributes, options]) => {
              const object = withDates(attributes);
              cookieOptions.set(object, withDates(options));
              return [name, object];
            }),
          );
        },
        toCookieOptions: (attributes: object) => cookieOptions.get(attributes),
        applySetCookies(headers: Headers, values: string[]) {
          headers.set("cookie", read(mergeProbe(headers, values)) as string);
        },
      });
    }
    return result;
  },
);

compatScenario("Set-Cookie parsing covers 1024 value and attribute combinations", async (ctx) => {
  const values = [
    ["", ""],
    ["one%2Ftwo", "one/two"],
    ['"hello world"', "hello world"],
    ["a=b", "a=b"],
  ] as const;
  const dates = [
    [null, null],
    ["Wed, 21 Oct 2015 07:28:00 GMT", Date.UTC(2015, 9, 21, 7, 28)],
    ["Sunday, 06-Nov-94 08:49:37 GMT", Date.UTC(1994, 10, 6, 8, 49, 37)],
    ["unrecognized", null],
  ] as const;
  const ages = [
    [null, null],
    ["0", 0],
    ["1800 seconds", 1800],
    ["invalid", null],
  ] as const;
  const paths = [null, "/", "/auth", "/account?tab=cookies"];
  const modes = [
    [[], {}, {}],
    [["Secure"], { secure: true }, { secure: true }],
    [["Partitioned"], { partitioned: true }, { partitioned: true }],
    [
      ["HttpOnly", "SameSite=NONE", "Priority=High"],
      { httponly: true, samesite: "none", priority: "High" },
      { httpOnly: true, sameSite: "none" },
    ],
  ] as const;
  const probes: Probe[] = [];
  const expectedJson: Details[] = [];
  for (const [wire, value] of values) {
    for (const [date, expires] of dates) {
      for (const [age, maxAge] of ages) {
        for (const path of paths) {
          for (const [flags, attributes, options] of modes) {
            const emitted = [`a=${wire}`, ...flags];
            const expected: Fields = { ...attributes, value };
            const expectedOptions: Fields = { ...options };
            if (date !== null) {
              emitted.push(`Expires=${date}`);
              expected.expires = expires;
              expectedOptions.expires = expires;
            }
            if (age !== null) {
              emitted.push(`Max-Age=${age}`);
              expected["max-age"] = maxAge;
              expectedOptions.maxAge = maxAge;
            }
            if (path !== null) {
              emitted.push(`Path=${path}`);
              expected.path = path;
              expectedOptions.path = path;
            }
            probes.push(detailProbe(`${emitted.join("; ")}, b=2; Path=/`));
            expectedJson.push([
              ["a", expected, expectedOptions],
              ["b", { value: "2", path: "/" }, { path: "/" }],
            ]);
          }
        }
      }
    }
  }
  expect(probes).toHaveLength(1024);
  const response = await ctx.rawRequest({
    path: "/api/auth/__test/cookie-utilities",
    method: "POST",
    json: probes,
    expectedJson,
  });
  expect(response.status).toBe(200);
  return response.body;
});
