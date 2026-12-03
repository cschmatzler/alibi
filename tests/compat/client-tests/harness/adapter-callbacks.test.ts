import { createRequire } from "node:module";

import { parse } from "@babel/parser";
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
    const factory = ({ check, helper, __proto__ }) => ({ case: () => { ${body} } });`,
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

test("adapter proof requires every expected callback row and a distinct passing Vitest task", () => {
  const rows = passingRows();
  expect(rows).toHaveLength(448);
  expect(adapterCallbackCases).toHaveLength(124);
  expect(adapterCallbackCases.filter(({ bindingHash }) => bindingHash)).toHaveLength(105);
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
  expect(report(true).pinnedTestMappings).toHaveLength(105);
  expect(report(true).unmapped).toEqual(
    adapterCallbackCases.filter(({ bindingHash }) => !bindingHash).map(({ id }) => id),
  );
  expect(report(false).pinnedTestMappings).toEqual([]);
  owner.adapterCallbacks!.Rust = "incomplete";
  expect(report(true).pinnedTestMappings).toEqual([]);
  expect(report(true).errors).toContain(`${owner.name}: invalid paired adapter callback receipt`);
});
