import { afterEach, expect, test, vi } from "vitest";

import { setAssurancePhase } from "../support/assurance/evidence";
import { pairedTracedCookies } from "../support/assurance/exact-transport";
import { cookiesAfterRemoval, wireMutationId } from "../support/assurance/wire";
import { compareValues } from "../support/compare";
import { projectResponseCookies } from "../support/response-cookies";
import { createTracingFetch, type TraceEntry } from "../support/trace";

const leftBaseURL = "http://localhost:3101";
const rightBaseURL = "http://localhost:3102";
const route = "/api/auth/get-session";
const scenario = "read local cookie policy";
const name = "fixture_session";
const context = { leftBaseURL, rightBaseURL, leftStartedAt: 0, rightStartedAt: 0 };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

function response(cookies: readonly string[]) {
  const headers = new Headers();
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(null, { headers });
}

async function traces(
  referenceCookies: readonly string[],
  candidateCookies = referenceCookies,
  beforeCandidate = false,
) {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_COOKIES", "1");
  const side = async (label: "TS" | "Rust", base: string, cookies: readonly string[]) => {
    vi.stubGlobal("fetch", async (request: Request) =>
      response(new URL(request.url).pathname === route ? cookies : []),
    );
    setAssurancePhase(scenario, label);
    const entries: TraceEntry[] = [];
    const fetch = createTracingFetch(base, "reader", entries);
    if (label === "Rust" && beforeCandidate) {
      // An earlier dispatch is not part of the paired comparison.
      await fetch("/fixture-control");
      entries.pop();
    }
    await fetch(route);
    return entries;
  };
  return {
    reference: await side("TS", leftBaseURL, referenceCookies),
    candidate: await side("Rust", rightBaseURL, candidateCookies),
  };
}

function compare({ reference, candidate }: Awaited<ReturnType<typeof traces>>) {
  const receipts: ReturnType<typeof pairedTracedCookies> = [];
  const differences = compareValues(
    { traces: reference },
    { traces: candidate },
    context,
    undefined,
    undefined,
    (index, left, right, comparedHttpOnly) => {
      receipts.push(
        ...pairedTracedCookies(
          scenario,
          reference[index]!,
          candidate[index]!,
          left,
          right,
          comparedHttpOnly,
        ),
      );
    },
  );
  return { differences, receipts };
}

test("duplicate named cookies retain distinct scopes and both effective removals are observable", async () => {
  const cookies = [
    `${name}=fixture-left; Path=/; HttpOnly`,
    `${name}=fixture-left; Path=/account; HttpOnly`,
  ];
  const observed = await traces(
    cookies,
    cookies.map((cookie) => cookie.replace("left", "right")),
  );
  const request = { actor: "reader", dispatch: 0, method: "GET", route, redirectHop: 0 };
  const clean = compare(observed);
  expect(clean.differences).toEqual([]);
  expect(clean.receipts).toEqual(
    (["drop-cookie", "drop-http-only"] as const).map((operator) => ({
      event: "wire-exact-cookie",
      scenario,
      operator,
      id: wireMutationId({ method: "GET", route, operator, pointer: [name], scenario }),
      reference: { request },
      candidate: { request },
    })),
  );

  for (const { operator } of clean.receipts) {
    const after = cookiesAfterRemoval(response(cookies), "", operator, name);
    expect(after).toBeDefined();
    const differences = compareValues(
      { traces: observed.reference },
      { traces: [{ ...observed.candidate[0], responseCookies: projectResponseCookies(after!) }] },
      context,
    );
    expect(differences).toHaveLength(2);
    expect(differences.every(({ path }) => path.startsWith("traces.0.responseCookies."))).toBe(
      true,
    );
  }
});

test("HttpOnly removal shadowed by the last cookie at the normalized scope makes no change", async () => {
  const cookies = [`${name}=first; Path=/; HttpOnly`, `${name}=last`];
  const before = projectResponseCookies(cookies);
  const after = cookiesAfterRemoval(response(cookies), "", "drop-http-only", name);
  expect(after).toBeDefined();
  expect(Object.keys(before)).toEqual([`${name};;/`]);
  expect(projectResponseCookies(after!)).toEqual(before);

  const observed = await traces(cookies);
  const result = compare(observed);
  expect(result.differences).toEqual([]);
  expect(result.receipts.map(({ operator }) => operator)).toEqual(["drop-cookie"]);
  expect(
    compareValues(
      { traces: observed.reference },
      { traces: [{ ...observed.candidate[0], responseCookies: projectResponseCookies(after!) }] },
      context,
    ),
  ).toEqual([]);
});

test("matching policy at a different dispatch or rewritten by both observations does not prove a removal", async () => {
  const cookies = [`${name}=fixture; HttpOnly`];
  expect(compare(await traces(cookies, cookies, true))).toEqual({ differences: [], receipts: [] });
  const rewritten = await traces(cookies);
  for (const [entry] of [rewritten.reference, rewritten.candidate]) entry!.responseCookies = {};
  expect(compare(rewritten)).toEqual({ differences: [], receipts: [] });
});

test("credential-derived cookie name patterns stay outside ordinary cookie evidence", async () => {
  const localFixture = await traces(["fixture_multi-placeholder=placeholder; HttpOnly"]);
  expect(compare(localFixture)).toEqual({ differences: [], receipts: [] });
});
