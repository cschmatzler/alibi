import { afterEach, expect, test, vi } from "vitest";

import { setAssurancePhase } from "../support/assurance/evidence";
import {
  confirmedExactTransportDetections,
  pairedTracedStatus,
} from "../support/assurance/exact-transport";
import type { SuiteResult } from "../support/assurance/processes";
import { wireMutationId, withWireOccurrence, type WireMutation } from "../support/assurance/wire";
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

test("named status proof shares wire discovery identity and stays within the scenario and step", async () => {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_STATUS", "1");
  vi.stubGlobal("fetch", async () => new Response(null, { status: 200 }));

  const route = "/__test/profiles/scim/api/auth/scim/v2/Users/{userId}";
  const path = "/__test/profiles/scim/api/auth/scim/v2/Users/fixture-user";
  const method = "GET";
  const occurrence = "pinned-item";
  const otherScenario = "read another fixture item";
  const otherStep = "later-read";
  const trace = async (label: "TS" | "Rust", name: string, step: string) => {
    const base = label === "TS" ? leftBaseURL : rightBaseURL;
    setAssurancePhase(name, label);
    const entries: TraceEntry[] = [];
    const fetch = createTracingFetch(base, "reader", entries);
    await withWireOccurrence(new URL(path, base), method, route, step, () => fetch(path));
    return entries;
  };
  const reference = await trace("TS", scenario, occurrence);
  const candidate = await trace("Rust", scenario, occurrence);
  const { compared, differences } = compare(reference, candidate);
  expect(differences).toEqual([]);
  expect(compared.mock.calls).toEqual([[0, 200, 200]]);
  const pair = pairedTracedStatus(scenario, reference[0]!, candidate[0]!, 200, 200);
  expect(pair?.candidate.request).toMatchObject({ method, route, occurrence });

  const other = await trace("Rust", scenario, otherStep);
  expect(pairedTracedStatus(scenario, reference[0]!, other[0]!, 200, 200)).toBeUndefined();

  const target = {
    kind: "wire",
    operator: "change-status",
    pointer: [],
    method,
    route,
  } as const;
  const mutation = (name: string, step?: string): WireMutation => {
    const request = { ...target, pointer: [], scenario: name, occurrence: step };
    return { ...request, id: wireMutationId(request) };
  };
  const expected = mutation(scenario, occurrence);
  const candidates = [
    expected,
    mutation(scenario, otherStep),
    mutation(otherScenario, occurrence),
    mutation(scenario),
  ];
  const suite = (
    name: string,
    pairs: unknown[],
  ): Pick<SuiteResult, "runId" | "outcomes" | "exactStatusPairs"> => ({
    runId: "run",
    outcomes: [{ name, status: "passed", coverage: {} }],
    exactStatusPairs: pairs,
  });
  const clean = suite(scenario, [{ ...pair, runId: "run" }]);
  expect(confirmedExactTransportDetections(candidates, clean, clean, clean).status).toEqual(
    new Map([[expected.id, new Set([scenario])]]),
  );
  for (const [name, step] of [
    [scenario, otherStep],
    [otherScenario, occurrence],
  ] as const) {
    const recorded = (observation: NonNullable<typeof pair>["candidate"]) => ({
      ...observation,
      request: { ...observation.request, occurrence: step },
    });
    const mismatched = suite(name, [
      {
        ...pair,
        runId: "run",
        scenario: name,
        reference: recorded(pair!.reference),
        candidate: recorded(pair!.candidate),
      },
    ]);
    expect(confirmedExactTransportDetections(candidates, clean, mismatched).status).toEqual(
      new Map(),
    );
  }
});
