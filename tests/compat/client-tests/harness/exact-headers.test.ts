import { afterEach, expect, test, vi } from "vitest";

import { setAssurancePhase } from "../support/assurance/evidence";
import { pairedTracedHeader } from "../support/assurance/exact-transport";
import { compareValues } from "../support/compare";
import { createTracingFetch, type TraceEntry } from "../support/trace";

const leftBaseURL = "http://127.0.0.1:3101";
const rightBaseURL = "http://127.0.0.1:3102";
const route = "/api/auth/get-session";
const scenario = "read fixture headers";
const context = { leftBaseURL, rightBaseURL, leftStartedAt: 0, rightStartedAt: 0 };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

async function exchange(response: (side: "TS" | "Rust") => Response) {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_HEADERS", "1");
  const traces = async (side: "TS" | "Rust", base: string) => {
    vi.stubGlobal("fetch", async () => response(side));
    setAssurancePhase(scenario, side);
    const entries: TraceEntry[] = [];
    await createTracingFetch(base, "reader", entries)(route);
    return entries;
  };
  return {
    reference: await traces("TS", leftBaseURL),
    candidate: await traces("Rust", rightBaseURL),
  };
}

function compare({ reference, candidate }: Awaited<ReturnType<typeof exchange>>) {
  const pairs: ReturnType<typeof pairedTracedHeader>[] = [];
  const literalNames: string[] = [];
  const differences = compareValues(
    { traces: reference },
    { traces: candidate },
    context,
    undefined,
    (index, name, left, right) => {
      literalNames.push(name);
      const pair = pairedTracedHeader(
        scenario,
        reference[index]!,
        candidate[index]!,
        name,
        left,
        right,
      );
      if (pair) pairs.push(pair);
    },
  );
  return { differences, pairs, literalNames };
}

test("only compared literal controls produce receipts and the receipts omit their values", async () => {
  const traces = await exchange(
    () =>
      new Response(null, {
        headers: {
          "x-fixture": "fixture-value",
          location: "/next",
          date: new Date(0).toUTCString(),
        },
      }),
  );
  const { pairs, differences, literalNames } = compare(traces);
  const request = { actor: "reader", dispatch: 0, method: "GET", route, redirectHop: 0 };
  expect(differences).toEqual([]);
  expect(pairs).toEqual([
    {
      event: "wire-exact-header",
      scenario,
      header: "x-fixture",
      reference: { request },
      candidate: { request },
    },
  ]);
  expect(literalNames).toEqual(["x-fixture"]);
});

test.each([
  ["restored default", "plain body", { status: 200 }, false],
  ["changed type", "{}", { status: 200, headers: { "content-type": "application/json" } }, true],
  [
    "omitted on null body",
    null,
    { status: 204, headers: { "content-type": "text/plain;charset=UTF-8" } },
    true,
  ],
] as const)(
  "Content-Type only counts when reconstruction changes it (%s)",
  async (_, body, init, eligible) => {
    const traces = await exchange(() => new Response(body, init));
    const { pairs, differences, literalNames } = compare(traces);
    expect(differences).toEqual([]);
    expect(literalNames).toEqual(["content-type"]);
    expect(pairs.map((pair) => pair?.header)).toEqual(eligible ? ["content-type"] : []);
  },
);

test("rewritten and omitted fields cannot witness a raw header comparison", async () => {
  const traces = await exchange(
    (side) => new Response(null, { headers: { "x-fixture": side, "x-omitted": "fixture" } }),
  );
  expect(compare(traces).differences.map(({ path }) => path)).toContain(
    "traces.0.responseHeaders.x-fixture",
  );

  for (const side of [traces.reference, traces.candidate]) {
    const headers = side[0]!.responseHeaders;
    headers["x-fixture"] = "rewritten";
    delete headers["x-omitted"];
  }
  const { differences, pairs, literalNames } = compare(traces);
  expect(differences).toEqual([]);
  expect(literalNames).toEqual(["x-fixture"]);
  expect(pairs).toEqual([]);
});
