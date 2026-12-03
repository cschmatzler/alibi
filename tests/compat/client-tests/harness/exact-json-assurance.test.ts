import { describe, expect, it } from "vitest";

import {
  assertExactJsonModel,
  assertExactJsonResponses,
  exactJsonDetections,
} from "../support/assurance/exact-json";
import { hasJsonBodyChange, mutateJsonBody } from "../support/assurance/json-wire";
import type { WireMutation } from "../support/assurance/wire";

describe("complete JSON response mutation proof", () => {
  const request = { method: "GET", route: "/api/auth/open-api/generate-schema" };
  const doc = { paths: { "/test": [{ enabled: false }, { enabled: true }] } };
  const scenario = "complete reference document";
  const run = "observed-fixture-run";
  const pair = {
    event: "wire-exact-json" as const,
    scenario,
    runId: run,
    ...request,
    referenceMethod: "GET",
    referenceRoute: "/api/auth/__test/server-api/schema",
    actual: doc,
    expected: doc,
  };
  const mutations: WireMutation[] = [
    {
      ...request,
      id: "wire:000000000000000000000001",
      scenario,
      kind: "wire",
      operator: "drop-field",
      pointer: ["paths", "/test", "0"],
    },
    {
      ...request,
      id: "wire:000000000000000000000002",
      scenario,
      kind: "wire",
      operator: "change-value",
      pointer: ["paths", "/test", "1", "enabled"],
    },
    {
      ...request,
      id: "wire:000000000000000000000003",
      scenario,
      kind: "wire",
      operator: "change-value",
      pointer: ["paths", "/test", "2"],
    },
    {
      ...request,
      id: "wire:000000000000000000000004",
      scenario,
      kind: "wire",
      operator: "change-status",
      pointer: [],
    },
    {
      ...request,
      id: "wire:000000000000000000000005",
      scenario,
      kind: "wire",
      route: "/api/auth/another-route",
      operator: "drop-field",
      pointer: ["paths"],
    },
  ];

  it("detects changed document paths for the matching response", () => {
    const detections = exactJsonDetections(mutations, [pair], run, new Set([scenario]));
    expect([...detections]).toEqual([
      [mutations[0]!.id, new Set([scenario])],
      [mutations[1]!.id, new Set([scenario])],
    ]);
    expect(doc.paths["/test"]).toEqual([{ enabled: false }, { enabled: true }]);
    expect(mutateJsonBody(doc, { operator: "drop-field", pointer: mutations[0]!.pointer })).toEqual(
      { changed: true, value: { paths: { "/test": [{ enabled: true }] } } },
    );
  });

  it("attributes a named request only to the same scenario and occurrence", () => {
    const [target, differentStep, differentScenario, unbound] = mutations;
    const occurrence = "before-update";
    const candidates = [
      { ...target!, occurrence },
      { ...differentStep!, occurrence: "after-update" },
      { ...differentScenario!, occurrence, scenario: "separate fixture", pointer: ["paths"] },
      { ...unbound!, ...request, operator: "drop-field" as const, pointer: ["paths"] },
    ];
    const scopedPair = { ...pair, occurrence };
    const detections = exactJsonDetections(candidates, [scopedPair], run, new Set([scenario]));
    expect([...detections.keys()]).toEqual([target!.id]);
  });

  it("applies the same edit rules to exact assertions and physical replay", () => {
    const data = JSON.parse('{"items":[{"__proto__":"observed"},1e100],"enabled":true}');
    const edits = [
      { operator: "change-value", pointer: ["items", "0", "__proto__"] },
      { operator: "drop-field", pointer: ["items", "0"] },
      { operator: "change-value", pointer: ["items", "1"] },
      { operator: "drop-field", pointer: ["items", "length"] },
      { operator: "change-value", pointer: ["missing"] },
      { operator: "drop-field", pointer: [] },
    ] as const;
    expect(edits.map((edit) => hasJsonBodyChange(data, edit))).toEqual([
      true,
      true,
      false,
      false,
      false,
      false,
    ]);
    expect(edits.map((edit) => mutateJsonBody(data, edit).changed)).toEqual([
      true,
      true,
      false,
      false,
      false,
      false,
    ]);
    const result = mutateJsonBody(data, edits[0]);
    expect(result).toEqual({
      changed: true,
      value: JSON.parse(
        '{"items":[{"__proto__":"observed__assurance_mutation"},1e100],"enabled":true}',
      ),
    });
  });

  it("compares the JSON response to the independent document embedded in the reference page", async () => {
    const reference = () =>
      new Response(`<script id="api-reference" type="application/json">
        ${JSON.stringify(doc)}
      </script>`);
    await expect(
      assertExactJsonResponses(Response.json(doc), reference(), "openapi-html"),
    ).resolves.toEqual(doc);
    await expect(
      assertExactJsonResponses(Response.json({ paths: {} }), reference(), "openapi-html"),
    ).rejects.toThrow("Complete JSON response differs");
  });

  it("uses the complete model recorded before the request", async () => {
    const model = { entries: ["first", "second"] };
    await expect(
      assertExactJsonModel(model, async () => {
        model.entries.pop();
        return Response.json({ entries: ["first"] });
      }),
    ).rejects.toThrow("Complete JSON response differs");
    const { referenceMethod: _method, referenceRoute: _route, ...observed } = pair;
    const detections = exactJsonDetections(
      mutations,
      [{ ...observed, model: true }],
      run,
      new Set([scenario]),
    );
    expect([...detections.keys()]).toEqual([mutations[0]!.id, mutations[1]!.id]);
  });

  it("requires a clean scenario with an exact response assertion", () => {
    expect(() => exactJsonDetections(mutations, [pair], run, new Set())).toThrow(
      "Exact JSON assertion has no matching clean scenario",
    );
    expect(() =>
      exactJsonDetections(mutations, [pair], "another-run", new Set([scenario])),
    ).toThrow("Exact JSON assertion has no matching clean scenario");
    expect(() =>
      exactJsonDetections(
        mutations,
        [{ ...pair, referenceRoute: pair.route }],
        run,
        new Set([scenario]),
      ),
    ).toThrow("Exact JSON assertion has no matching clean scenario");
    expect(() =>
      exactJsonDetections(mutations, [{ ...pair, expected: {} }], run, new Set([scenario])),
    ).toThrow("Exact JSON assertion has no matching clean scenario");
  });
});
