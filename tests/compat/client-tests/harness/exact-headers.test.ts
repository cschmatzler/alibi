import { afterEach, expect, test, vi } from "vitest";

import { setAssurancePhase } from "../support/assurance/evidence";
import { pairedTracedHeader } from "../support/assurance/exact-transport";
import { responseWithoutHeader } from "../support/assurance/wire";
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

async function exchange(response: (side: "TS" | "Rust") => Response, candidateActor = "reader") {
  vi.stubEnv("COMPAT_ASSURANCE_EXACT_HEADERS", "1");
  const traces = async (side: "TS" | "Rust", base: string) => {
    vi.stubGlobal("fetch", async () => response(side));
    setAssurancePhase(scenario, side);
    const entries: TraceEntry[] = [];
    await createTracingFetch(base, side === "TS" ? "reader" : candidateActor, entries)(route);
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
    (index, name, left, right, presenceOnly) => {
      literalNames.push(name);
      const pair = pairedTracedHeader(
        scenario,
        reference[index]!,
        candidate[index]!,
        name,
        left,
        right,
        presenceOnly,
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
  ["former string default", "plain body", { status: 200 }, true],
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

test("normalized URL headers prove exact presence without recording destinations", async () => {
  const traces = await exchange((side) => {
    const base = side === "TS" ? leftBaseURL : rightBaseURL;
    return new Response(null, {
      headers: {
        location: `${base}/next`,
        "content-location": `${base}/api/auth/scim/v2/Users/fixture-item`,
      },
    });
  });
  const result = compare(traces);
  expect(result.differences).toEqual([]);
  const request = { actor: "reader", dispatch: 0, method: "GET", route, redirectHop: 0 };
  expect(result.pairs).toEqual(
    ["location", "content-location"].map((header) => ({
      event: "wire-exact-header",
      scenario,
      header,
      reference: { request },
      candidate: { request },
    })),
  );

  const candidate = traces.candidate[0]!;
  delete candidate.responseHeaders.location;
  expect(compare(traces).differences).toContainEqual({
    path: "traces.0.responseHeaders.location",
    reason: "field presence differs",
  });
  expect(compare(traces).pairs).toEqual([]);
});

test("normalized URL header proof rejects the wrong occurrence", async () => {
  const traces = await exchange(
    () => new Response(null, { headers: { location: "/next" } }),
    "other",
  );
  const [candidate] = traces.candidate;
  candidate!.actor = "reader";
  expect(compare(traces)).toEqual({ differences: [], literalNames: ["location"], pairs: [] });
});

test("header removal preserves invalid UTF-8 bytes and the remaining response metadata", async () => {
  const bytes = Uint8Array.of(0xef, 0xbb, 0xbf, 0x80, 0xff, 0x0a);
  const headers = new Headers({
    "content-type": "text/plain;charset=UTF-8",
    "content-length": String(bytes.length),
    "x-fixture": "kept",
  });
  headers.append("set-cookie", "first=fixture; Path=/");
  headers.append("set-cookie", "second=fixture; Path=/");
  const original = new Response(bytes, { status: 201, statusText: "Fixture", headers });
  const result = await responseWithoutHeader(original, "content-type");
  expect(result.headers.has("content-type")).toBe(false);
  expect(result.headers.get("x-fixture")).toBe("kept");
  expect(result.headers.get("content-length")).toBe(original.headers.get("content-length"));
  expect(result.headers.getSetCookie()).toEqual(original.headers.getSetCookie());
  expect(result.status).toBe(original.status);
  expect(result.statusText).toBe(original.statusText);
  expect(new Uint8Array(await result.clone().arrayBuffer())).toEqual(bytes);
  expect(new Uint8Array(await result.arrayBuffer())).toEqual(bytes);
  expect(original.bodyUsed).toBe(false);
});

test.each([200, 204, 205, 304])("header removal retains a null body on %s", async (status) => {
  const original = new Response(null, { status, headers: { "content-type": "application/json" } });
  const result = await responseWithoutHeader(original, "content-type");
  expect(result.headers.has("content-type")).toBe(false);
  expect(result.body).toBeNull();
});

test("header removal distinguishes an empty byte body and leaves absent headers alone", async () => {
  const original = new Response(new Uint8Array(), {
    headers: { "content-type": "application/json" },
  });
  expect(await responseWithoutHeader(original, "location")).toBe(original);
  const result = await responseWithoutHeader(original, "content-type");
  expect(result.body).not.toBeNull();
  expect(result.headers.has("content-type")).toBe(false);
  expect((await result.arrayBuffer()).byteLength).toBe(0);
});
