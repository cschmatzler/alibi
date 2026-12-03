import { afterEach, expect, test, vi } from "vitest";

import { setAssurancePhase } from "../support/assurance/evidence";
import { pairedTracedStatus } from "../support/assurance/exact-status";
import { compareValues } from "../support/compare";
import { createTracingFetch, type TraceEntry } from "../support/trace";

const leftBaseURL = "http://127.0.0.1:3101";
const rightBaseURL = "http://127.0.0.1:3102";
const route = "/api/auth/get-session";
const scenario = "read the session";
const context = { leftBaseURL, rightBaseURL, leftStartedAt: 0, rightStartedAt: 0 };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

async function traces(base: string, label: "TS" | "Rust", actor = "reader") {
  setAssurancePhase(scenario, label);
  const entries: TraceEntry[] = [];
  const fetch = createTracingFetch(base, actor, entries);
  await fetch("/api/auth/ok");
  return entries;
}

function compare(left: TraceEntry[], right: TraceEntry[]) {
  const compared = vi.fn<(index: number, reference: number, candidate: number) => void>();
  const differences = compareValues({ traces: left }, { traces: right }, context, compared);
  return { compared, differences };
}

test("the literal comparator binds a real response at the matching redirect hop", async () => {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_STATUS", "1");
  vi.stubGlobal("fetch", async (request: Request) =>
    new URL(request.url).pathname === route
      ? new Response(null, { status: 204 })
      : new Response(null, {
          status: 302,
          headers: { location: new URL(route, request.url).href },
        }),
  );
  const left = await traces(leftBaseURL, "TS");
  const right = await traces(rightBaseURL, "Rust");
  const { compared, differences } = compare(left, right);
  expect(differences).toEqual([]);
  expect(compared.mock.calls).toEqual([
    [0, 302, 302],
    [1, 204, 204],
  ]);
  const observation = {
    request: { actor: "reader", dispatch: 1, method: "GET", route, redirectHop: 1 },
    status: 204,
  };
  expect(pairedTracedStatus(scenario, left[1]!, right[1]!, 204, 204)).toEqual({
    event: "wire-exact-status",
    scenario,
    reference: observation,
    candidate: observation,
  });
  const otherActor = await traces(rightBaseURL, "Rust", "other reader");
  expect(pairedTracedStatus(scenario, left[1]!, otherActor[1]!, 204, 204)).toBeUndefined();
});

test("ignored, rewritten and unequal statuses provide no exact response evidence", async () => {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_STATUS", "1");
  vi.stubGlobal("fetch", async () => new Response(null, { status: 204 }));
  const left = await traces(leftBaseURL, "TS");
  const right = await traces(rightBaseURL, "Rust");

  right[0]!.responseStatus = 200;
  const unequal = compare(left, right);
  expect(unequal.differences.map(({ path }) => path)).toContain("traces.0.responseStatus");
  expect(unequal.compared).not.toHaveBeenCalled();

  for (const [trace] of [left, right]) {
    Object.defineProperty(trace!, "responseStatus", { enumerable: false });
  }
  const ignored = compare(left, right);
  expect(ignored.differences).toEqual([]);
  expect(ignored.compared).not.toHaveBeenCalled();

  for (const [trace] of [left, right]) {
    Object.defineProperty(trace!, "responseStatus", { enumerable: true, value: 200 });
  }
  const rewritten = compare(left, right);
  expect(rewritten.differences).toEqual([]);
  expect(rewritten.compared.mock.calls).toEqual([[0, 200, 200]]);
  expect(pairedTracedStatus(scenario, left[0]!, right[0]!, 200, 200)).toBeUndefined();
});
