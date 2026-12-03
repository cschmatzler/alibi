import { createRequire } from "node:module";

import { parse } from "@babel/parser";
import { addSegment, GenMapping, toEncodedMap } from "@jridgewell/gen-mapping";
import { expect, test } from "vitest";

import {
  adapterCallbackCases,
  adapterCallbackReceipt,
  adapterCallbackScenario,
  adapterCallbackScenarioFile,
  verifyAdapterCallbackRows,
} from "../../reference-server/fixtures/adapter-callbacks";
import {
  adapterCallbackProofs,
  matchesAdapterPublishSpan,
  matchAdapterCallbackProof,
} from "../support/assurance/adapter-callback-manifest";
import { upstreamPin } from "../support/assurance/common";
import type { Inventory } from "../support/assurance/inventory";
import type { SuiteResult } from "../support/assurance/processes";
import { assuranceReport } from "../support/assurance/report";

const require = createRequire(import.meta.url);
const { default: traverse } = require("@babel/traverse") as typeof import("@babel/traverse");

function proofFor(body: string, assertionModule = "vitest") {
  const tree = parse(
    `import { expect } from ${JSON.stringify(assertionModule)};
    const factory = ({ check, helper, __proto__ }) => ({ case: async () => { ${body} } });`,
    { sourceType: "module", plugins: ["typescript"] },
  );
  let proof: ReturnType<typeof adapterCallbackProofs> | undefined;
  traverse(tree, {
    ArrowFunctionExpression(path) {
      if (!path.parentPath.isObjectProperty()) return;
      const factory = path.getFunctionParent();
      if (!factory) throw new Error("Missing test factory");
      proof = adapterCallbackProofs(path, factory);
      path.stop();
    },
  });
  if (!proof) throw new Error("Missing test callback");
  return proof;
}

test("adapter proof normalizes erased types and binding-preserving syntax", () => {
  const source = proofFor(`
    type Alias = number;
    interface Entry { value: Alias }
    if (check()) { helper(); }
    for (const entry of check()) { helper(entry); }
    expect({ helper }).toBe(undefined);
  `);
  const published = proofFor(`
    if (check()) helper();
    for (const entry of check()) helper(entry);
    expect({ helper: helper }).toBe(void 0);
  `);
  expect(source.exact).not.toBe(published.exact);
  expect(matchAdapterCallbackProof(source, published)).toBe(source.normalized);
  expect(source.normalized).not.toBeNull();
  expect(matchAdapterCallbackProof(source, source)).toBe(source.exact);
});

test.each([
  [
    "runtime declarations",
    "if (check()) { const scoped = helper(); expect(scoped); }",
    "if (check()) expect(helper());",
  ],
  [
    "shadowed undefined",
    "const undefined = 42; expect(undefined);",
    "const undefined = 42; expect(void 0);",
  ],
  ["the prototype setter", "expect({ __proto__ });", "expect({ __proto__: __proto__ });"],
  [
    "evaluation order",
    "if (check()) { expect(check() + helper()); }",
    "if (check()) expect(helper() + check());",
  ],
  ["direct eval", "if (check()) { eval('helper()'); }", "if (check()) eval('helper()');"],
])("adapter proof rejects differences in %s", (_reason, source, published) => {
  expect(matchAdapterCallbackProof(proofFor(source), proofFor(published))).toBeNull();
});

test("adapter proof requires the original assertion binding", () => {
  expect(
    matchAdapterCallbackProof(
      proofFor("if (check()) { expect(helper()); }"),
      proofFor("if (check()) expect(helper());", "another-assertion-library"),
    ),
  ).toBeNull();
});

test.each([
  [
    "call before optional member lookup",
    "const options = helper(); if (options.advanced?.mode === 'uuid') check();",
    "if (helper().advanced?.mode === 'uuid') check();",
  ],
  [
    "await before a method call with its original receiver",
    "const rows = await helper(); rows.forEach(check);",
    "(await helper()).forEach(check);",
  ],
  [
    "await before the next constant is initialized",
    "const rows = await helper(); const ids = rows.map(check); expect(ids);",
    "const ids = (await helper()).map(check); expect(ids);",
  ],
])(
  "adapter proof admits a single use at the first evaluation of %s",
  (_reason, source, published) => {
    const proof = proofFor(source);
    expect(matchAdapterCallbackProof(proof, proofFor(published))).toBe(proof.inlined);
    expect(proof.inlined).not.toBeNull();
  },
);

test.each([
  ["intervening call", "const value = helper(); check(); value.run();", "check(); helper().run();"],
  [
    "getter in the call target",
    "const value = helper(); check.method(value);",
    "check.method(helper());",
  ],
  [
    "getter in the left operand",
    "const value = helper(); check.value + value;",
    "check.value + helper();",
  ],
  [
    "earlier suspension",
    "const value = await helper(); (await check()).consume(value);",
    "(await check()).consume(await helper());",
  ],
  [
    "added suspension",
    "const value = await helper(); value.run();",
    "(await await helper()).run();",
  ],
  [
    "shorthand use",
    "const value = helper(); const result = { value }; expect(result);",
    "const result = { value: helper() }; expect(result);",
  ],
  ["repeated use", "const value = helper(); value.check(value);", "helper().check(helper());"],
  [
    "changed lexical binding",
    "const value = helper(); { const helper = check; value.run(); }",
    "{ const helper = check; helper().run(); }",
  ],
  ["changed callee receiver", "const value = helper.method; value();", "helper.method();"],
])("adapter single-use proof rejects %s", (_reason, source, published) => {
  expect(matchAdapterCallbackProof(proofFor(source), proofFor(published))).toBeNull();
});

function passingRows() {
  const identities = JSON.parse(adapterCallbackReceipt) as [string, string][];
  return identities.map(([identity, runtimeHash], index) => {
    const [suite, key] = JSON.parse(identity) as [string, string];
    return {
      suite,
      key,
      runtimeHash,
      assertions: 1,
      task: { id: String(index), mode: "run", result: { state: "pass" } },
    };
  });
}

test("adapter proof substitutes initialized integer constants and folds exact subtraction", () => {
  const source = proofFor("const count = 10; await helper(count); expect(count - 2);");
  const runtime = proofFor("await helper(10); expect(8);");
  expect(matchAdapterCallbackProof(source, runtime)).toBe(source.integers);
  expect(source.integers).not.toBeNull();
});

test.each([
  ["fractional spelling", "const n = 5.0000000000000001; expect(n);", "expect(5);"],
  ["fractional runtime spelling", "const n = 5; expect(n);", "expect(5.0000000000000001);"],
  ["unsafe integer", "const n = 9007199254740992; expect(n);", "expect(9007199254740992);"],
  ["nonfinite literal", "const n = 1e999; expect(n);", "expect(1e999);"],
  ["coercion", "const n = 5; expect(n - '2');", "expect(3);"],
  ["read before initialization", "expect(n); const n = 5;", "expect(5);"],
  ["shadowing", "const n = 5; { const n = 6; expect(n); }", "{ expect(5); }"],
  ["writes", "const n = 5; n = 6; expect(n);", "expect(5);"],
  ["regex escape drift", String.raw`expect(/\d/i);`, "expect(/d/i);"],
  ["regex flag drift", "expect(/x/i);", "expect(/x/g);"],
  [
    "escaping regex",
    "const re = /x/g; const get = () => re; check(get);",
    "const get = () => /x/g; check(get);",
  ],
  [
    "reused regex",
    "const re = /x/g; re.test('x'); re.test('x');",
    "/x/g.test('x'); /x/g.test('x');",
  ],
  [
    "earlier matcher evaluation",
    "const re = /x/i; expect(check()).toMatch(re);",
    "expect(check()).toMatch(/x/i);",
  ],
])("adapter constant proof rejects %s", (_reason, source, published) => {
  expect(matchAdapterCallbackProof(proofFor(source), proofFor(published))).toBeNull();
});

test("the reproduced publish map must bind both ends and every mapped point of a callback", () => {
  const source = "()=>{}; next()";
  const runtime = "x=>{}";
  const map = new GenMapping();
  addSegment(map, 0, 0, "source.ts", 0, 0);
  addSegment(map, 0, 4, "source.ts", 0, 5);
  const matches = (authoredEnd: number) =>
    matchesAdapterPublishSpan(
      toEncodedMap(map).mappings,
      source,
      runtime,
      [0, authoredEnd],
      [0, 5],
    );
  expect(matches(6)).toBe(true);
  expect(matches(7)).toBe(false);
  addSegment(map, 0, 2, "source.ts", 0, 8);
  expect(matches(6)).toBe(false);
});

test("adapter proof requires every expected callback row and a distinct passing Vitest task", () => {
  const rows = passingRows();
  expect(rows).toHaveLength(448);
  expect(adapterCallbackCases).toHaveLength(124);
  expect(adapterCallbackCases.filter(({ bindingHash }) => bindingHash)).toHaveLength(124);
  expect(verifyAdapterCallbackRows([...rows].reverse())).toBe(adapterCallbackReceipt);

  const first = rows[0]!;
  expect(() => verifyAdapterCallbackRows(rows.slice(1))).toThrow("Missing adapter callback rows");
  expect(() => verifyAdapterCallbackRows([...rows, first])).toThrow(
    "Duplicate adapter callback row",
  );
  expect(() =>
    verifyAdapterCallbackRows([{ ...first, runtimeHash: "wrong callback hash" }, ...rows.slice(1)]),
  ).toThrow("Wrong adapter callback identity");
  expect(() =>
    verifyAdapterCallbackRows([
      { ...first, task: { ...first.task, mode: "skip", result: { state: "skip" } } },
      ...rows.slice(1),
    ]),
  ).toThrow("Adapter callback row did not pass with assertions");
  expect(() => verifyAdapterCallbackRows([{ ...first, assertions: 0 }, ...rows.slice(1)])).toThrow(
    "Adapter callback row did not pass with assertions",
  );
});

test("the grouped report credits only matched source callbacks from an exact managed pair", () => {
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [
      ...new Map(
        adapterCallbackCases.map(({ source, sourceSha256 }) => [
          source,
          {
            id: source,
            package: "@better-auth/test-utils",
            path: source.slice(4),
            origin: "repository" as const,
            sha256: sourceSha256,
          },
        ]),
      ).values(),
    ],
    surfaces: adapterCallbackCases.map(({ sourceSha256, bindingHash, ...entry }) => ({
      ...entry,
      kind: "upstream-test",
      dynamic: true,
    })),
    mutations: [],
  };
  const coverage = {
    schemaVersion: 1 as const,
    runId: "adapter-test",
    inventoryDigest: inventory.digest,
    version: inventory.version,
    scenario: adapterCallbackScenario,
    hits: {},
    loaded: [inventory.sources[0]!.id],
    mutation: null,
    mutationHits: 0,
  };
  const owner: SuiteResult["outcomes"][number] = {
    name: adapterCallbackScenario,
    file: adapterCallbackScenarioFile,
    status: "passed",
    adapterCallbacks: { TS: adapterCallbackReceipt, Rust: adapterCallbackReceipt },
    coverage: { TS: coverage },
  };
  const controls = { runId: coverage.runId, harnessDigest: "harness", code: 0, timedOut: false };
  const suite: SuiteResult = {
    ...controls,
    complete: true,
    inventoryDigest: inventory.digest,
    paths: [adapterCallbackScenarioFile],
    registered: [owner.name],
    outcomes: [owner],
    wireCandidates: [],
    wireReceipts: [],
    errors: [],
  };
  const policy = {
    schemaVersion: 1,
    upstreamVersion: inventory.version,
    commit: inventory.commit,
    excludedPackages: [],
    excludedSurfaces: [],
    contracts: [],
    equivalentMutations: [],
  };
  const report = (candidateBuiltByRun: boolean) =>
    assuranceReport(inventory, policy, suite, undefined, "parity", {
      controls,
      candidateBuiltByRun,
    });
  expect(report(true).pinnedTestMappings).toHaveLength(124);
  expect(report(true).unmapped).toEqual([]);
  expect(report(false).pinnedTestMappings).toEqual([]);
  owner.adapterCallbacks!.Rust = "incomplete";
  expect(report(true).pinnedTestMappings).toEqual([]);
  expect(report(true).errors).toContain(`${owner.name}: invalid paired adapter callback receipt`);
});
