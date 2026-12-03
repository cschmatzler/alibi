import {
  HOST_COOKIE_PREFIX,
  SECURE_COOKIE_PREFIX,
  getSessionCookie,
  stripSecureCookiePrefix,
} from "better-auth/cookies";
import { expect } from "vitest";

import { selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const source = "packages/better-auth/src/cookies/cookies.test.ts";
const hash = "b7e9b4646b6b95d201789c79742896545dfa09c6d80b73b44a27140a3b4b0bb0";
const pinnedTests = (
  await Promise.all([
    selectedPinnedTests(source, hash, "cookie-utils stripSecureCookiePrefix", [
      "should strip __Secure- prefix from cookie name",
      "should strip __Host- prefix from cookie name",
      "should return cookie name unchanged if no prefix",
      "should handle cookie names with prefix-like strings in the middle",
      "should handle empty string",
      "should handle cookie names that are exactly the prefix",
      "should prioritize __Secure- prefix over __Host- prefix",
      "should handle cookie names with dots and special characters",
    ]),
    selectedPinnedTests(source, hash, "getSessionCookie", [
      "prefers the __Secure- cookie when a non-secure leftover is also present",
      "does not fall back to a non-secure cookie when the __Secure- value is empty",
    ]),
    selectedPinnedTests(source, hash, "Cookie header without whitespace after semicolon", [
      "getSessionCookie finds the session cookie when separator is `;` only",
    ]),
  ])
).flat();

type SessionOptions = Parameters<typeof getSessionCookie>[1];
type Probe =
  | { operation: "stripPrefix"; name: string }
  | { operation: "session"; header: string | null; prefix?: string; name?: string };

const stripProbe = (name: string): Probe => ({ operation: "stripPrefix", name });
const sessionProbe = (source: Request | Headers, options?: SessionOptions): Probe => ({
  operation: "session",
  header: (source instanceof Request ? source.headers : source).get("cookie"),
  prefix: options?.cookiePrefix,
  name: options?.cookieName,
});

compatScenario(
  "pinned cookie prefixes and raw session selection match both runtimes",
  async (ctx) => {
    const fixtures = new Map<string, Probe>();
    const record = (probe: Probe) => fixtures.set(JSON.stringify(probe), probe);
    for (const test of pinnedTests) {
      await test.run(
        {
          expect,
          HOST_COOKIE_PREFIX,
          SECURE_COOKIE_PREFIX,
          stripSecureCookiePrefix(name: string) {
            record(stripProbe(name));
            return stripSecureCookiePrefix(name);
          },
          getSessionCookie(source: Request | Headers, options?: SessionOptions) {
            record(sessionProbe(source, options));
            return getSessionCookie(source, options);
          },
        },
        { record: false },
      );
    }
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/cookie-utilities",
      method: "POST",
      json: [...fixtures.values()],
    });
    const results = response.body as (string | null)[];
    expect(response.status).toBe(200);
    expect(results).toHaveLength(fixtures.size);
    const observed = new Map([...fixtures.keys()].map((key, index) => [key, results[index]!]));
    const read = (probe: Probe) => {
      const key = JSON.stringify(probe);
      if (!observed.has(key)) throw new Error(`The pinned cookie case did not request ${key}`);
      return observed.get(key)!;
    };
    for (const test of pinnedTests) {
      await test.run({
        expect,
        HOST_COOKIE_PREFIX,
        SECURE_COOKIE_PREFIX,
        stripSecureCookiePrefix: (name: string) => read(stripProbe(name)),
        getSessionCookie: (source: Request | Headers, options?: SessionOptions) =>
          read(sessionProbe(source, options)),
      });
    }
    return results;
  },
);

compatScenario(
  "raw session cookie selection covers 1024 name and value combinations",
  async (ctx) => {
    const regular = [
      { wire: undefined, value: undefined },
      { wire: "", value: "" },
      { wire: "current", value: "current" },
      { wire: "encoded%2Evalue", value: "encoded.value" },
    ];
    const secure = [
      { wire: undefined, value: undefined },
      { wire: "", value: "" },
      { wire: "secure", value: "secure" },
      { wire: '"quoted"', value: "quoted" },
    ];
    const probes: Probe[] = [];
    const expectedJson: (string | null)[] = [];
    for (const prefix of [undefined, "", "tenant", "multi-tenant"]) {
      for (const name of [undefined, "", "account_token", "account-token"]) {
        const stem = prefix ?? "better-auth";
        const token = name ?? "session_token";
        for (const dot of regular) {
          for (const dotSecure of secure) {
            for (const legacy of [[], ["regular"], ["secure"], ["regular", "secure"]]) {
              const pairs = [];
              if (dot.wire !== undefined) pairs.push(`${stem}.${token}=${dot.wire}`);
              if (dotSecure.wire !== undefined) {
                pairs.push(`__Secure-${stem}.${token}=${dotSecure.wire}`);
              }
              if (legacy.includes("regular")) pairs.push(`${stem}-${token}=legacy-regular`);
              if (legacy.includes("secure")) pairs.push(`__Secure-${stem}-${token}=legacy-secure`);
              probes.push({ operation: "session", header: pairs.join("; ") || null, prefix, name });
              const fallback = legacy.includes("secure")
                ? "legacy-secure"
                : legacy.includes("regular")
                  ? "legacy-regular"
                  : null;
              expectedJson.push((dotSecure.value ?? dot.value) || fallback);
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
  },
);
