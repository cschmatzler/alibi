import { expect, test } from "vitest";

import {
  adapterCallbackCases,
  adapterCallbackReceipt,
  adapterCallbackScenario,
  adapterCallbackScenarioFile,
  verifyAdapterCallbackRows,
} from "../../reference-server/fixtures/adapter-callbacks";
import { upstreamPin } from "../support/assurance/common";
import type { Inventory } from "../support/assurance/inventory";
import type { SuiteResult } from "../support/assurance/processes";
import { assuranceReport } from "../support/assurance/report";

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
  expect(adapterCallbackCases.filter(({ bindingHash }) => bindingHash)).toHaveLength(79);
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
  expect(report(true).pinnedTestMappings).toHaveLength(79);
  expect(report(true).unmapped).toEqual(
    adapterCallbackCases.filter(({ bindingHash }) => !bindingHash).map(({ id }) => id),
  );
  expect(report(false).pinnedTestMappings).toEqual([]);
  owner.adapterCallbacks!.Rust = "incomplete";
  expect(report(true).pinnedTestMappings).toEqual([]);
  expect(report(true).errors).toContain(`${owner.name}: invalid paired adapter callback receipt`);
});
