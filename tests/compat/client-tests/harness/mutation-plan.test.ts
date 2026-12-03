import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test, vi } from "vitest";

import { digest, readJSON, upstreamPin, writeJSON } from "../support/assurance/common";
import type { Inventory } from "../support/assurance/inventory";
import {
  mutationCampaign,
  mutationPlanOwners,
  mutationPlanSchema,
  validateMutationPlanInventory,
} from "../support/assurance/mutations";
import {
  readSuiteReceipt,
  runSuite,
  startFixture,
  type SuiteResult,
} from "../support/assurance/processes";

vi.mock(import("../support/assurance/processes"), async (original) => ({
  ...(await original()),
  runSuite: vi.fn(),
  startFixture: vi.fn(),
}));

const paths = ["tests/owner.test.ts"];
const registered = ["heuristic", "fast", "contract"];
const mutations = ["explicit", "required", "all"].map((id) => ({
  id,
  source: "fixture",
  sourceHash: digest("x"),
  start: 0,
  end: 1,
  original: "x",
  replacement: "false",
  operator: "negate-condition" as const,
  line: 1,
}));
const inventory: Inventory = {
  schemaVersion: 1,
  version: upstreamPin.version,
  commit: upstreamPin.commit,
  digest: digest("inventory"),
  sources: [],
  surfaces: [{ id: "fixture#branch:0:0", source: "fixture", kind: "branch", name: "arm", line: 1 }],
  mutations,
};
const input = {
  schemaVersion: 1,
  inventoryDigest: inventory.digest,
  mutations: [
    { id: "explicit", scenarios: ["fast"] },
    { id: "required", scenarios: ["fast"] },
    { id: "all", scenarios: registered },
  ],
};

test("a mutation plan rejects duplicate, stale and unknown identities even for overridden owners", () => {
  const valid = mutationPlanSchema.parse(input);
  validateMutationPlanInventory(valid, inventory);
  expect(() =>
    validateMutationPlanInventory({ ...valid, inventoryDigest: digest("old") }, inventory),
  ).toThrow("inventory digest is stale");
  expect(() =>
    validateMutationPlanInventory(
      { ...valid, mutations: [{ id: "unknown", scenarios: ["fast"] }] },
      inventory,
    ),
  ).toThrow("unknown source mutations: unknown");
  expect(() =>
    mutationPlanSchema.parse({ ...input, mutations: [input.mutations[0], input.mutations[0]] }),
  ).toThrow("Duplicate mutation: explicit");
  expect(() =>
    mutationPlanSchema.parse({
      ...input,
      mutations: [{ id: "explicit", scenarios: ["fast", "fast"] }],
    }),
  ).toThrow("Duplicate scenario for mutation: explicit");
  const policy = new Map([["required", ["contract"]]]);
  expect(() => mutationPlanOwners(valid, ["heuristic", "contract"], policy)).toThrow(
    "scenarios are not registered for explicit: fast",
  );
  expect(() =>
    mutationPlanOwners(
      { ...valid, mutations: [{ id: "required", scenarios: ["old name"] }] },
      registered,
      policy,
    ),
  ).toThrow("scenarios are not registered for required: old name");
  expect(() =>
    mutationPlanOwners(valid, registered, new Map([["required", ["unselected contract"]]])),
  ).toThrow("no registered policy owner for required");
});

function suite(names: string[]): SuiteResult {
  return {
    runId: "test-campaign",
    inventoryDigest: inventory.digest,
    harnessDigest: digest("harness"),
    paths,
    code: 0,
    timedOut: false,
    complete: true,
    registered: names,
    outcomes: names.map((name) => ({
      name,
      status: "passed",
      file: paths[0],
      coverage: {
        TS: {
          schemaVersion: 1,
          runId: "test-campaign",
          inventoryDigest: inventory.digest,
          scenario: name,
          version: upstreamPin.version,
          hits: Object.fromEntries<number>(name === "heuristic" ? [["fixture#branch:0:0", 1]] : []),
          loaded: ["fixture"],
          mutation: null,
          mutationHits: 0,
        },
      },
    })),
    wireCandidates: [],
    wireReceipts: [],
    errors: [],
  };
}

test("a mutation plan reuses a pristine journal and replays its exact effective owners once", async () => {
  const directory = await mkdtemp(join(tmpdir(), "alibi-mutation-plan-"));
  const baseline = suite(registered);
  const pristine = join(directory, "pristine");
  const campaignDirectory = join(directory, "campaign");
  try {
    await mkdir(pristine);
    const {
      registered: names,
      outcomes,
      wireCandidates,
      wireReceipts,
      exactJsonPairs,
      ...metadata
    } = baseline;
    const journal =
      [
        ...names.map((name) => ({ event: "registered", runId: baseline.runId, name })),
        ...outcomes.map((outcome) => ({ event: "finished", runId: baseline.runId, ...outcome })),
      ]
        .map((event) => JSON.stringify(event))
        .join("\n") + "\n";
    await writeFile(join(pristine, "events.jsonl"), journal);
    await writeJSON(join(pristine, "suite.json"), { ...metadata, journalDigest: digest(journal) });

    const fixture = vi.mocked(startFixture);
    const replays = vi.mocked(runSuite);
    fixture.mockImplementation(async ({ sourceMutation }) => ({
      url: "http://localhost",
      inventoryPath: "",
      sourceMutationPath: sourceMutation?.mutation.id,
      stop: async () => {},
    }));
    replays.mockImplementation(async ({ right, env }) => {
      const id = right.sourceMutationPath;
      const names = env?.COMPAT_ASSURANCE_SCENARIOS
        ? (JSON.parse(env.COMPAT_ASSURANCE_SCENARIOS) as string[])
        : registered;
      const result = suite(names);
      if (id === "explicit" || id === "required") {
        result.code = 1;
        const outcome = result.outcomes[0]!;
        outcome.status = "failed";
        outcome.phase = "Rust";
        outcome.failure = "assertion";
        outcome.coverage.Rust = {
          ...outcome.coverage.TS!,
          mutation: id,
          mutationHits: id === "explicit" ? 1 : 0,
        };
      }
      return result;
    });

    const campaign = await mutationCampaign({
      directory: campaignDirectory,
      runId: baseline.runId,
      inventory,
      inventoryPath: "",
      paths,
      budget: 3,
      suiteJobs: 1,
      priority: [],
      owners: new Map([["required", ["contract", "unselected alternate"]]]),
      mutationPlan: mutationPlanSchema.parse(input),
      pristineBaseline: { directory: pristine, suite: baseline },
    });
    const effective = { explicit: ["fast"], required: ["contract"], all: registered };
    expect(campaign.scenarioOwners).toEqual(effective);
    expect(await readJSON(join(campaignDirectory, "mutations.json"))).toMatchObject({
      scenarioOwners: effective,
      selected: ["explicit", "required", "all"],
      confirmation: true,
    });
    expect(await readSuiteReceipt(join(campaignDirectory, "baseline"))).toMatchObject({
      runId: baseline.runId,
      registered,
      outcomes,
    });
    expect(
      campaign.results.map(({ status, killingScenarios }) => [status, killingScenarios]),
    ).toEqual([
      ["killed", ["fast"]],
      ["inconclusive", []],
      ["not-reached", []],
    ]);
    expect(
      replays.mock.calls.map(([{ env, right }]) => [
        right.sourceMutationPath,
        env?.COMPAT_ASSURANCE_SCENARIOS,
      ]),
    ).toEqual([
      ["explicit", JSON.stringify(["fast"])],
      ["required", JSON.stringify(["contract"])],
      ["all", undefined],
      [undefined, undefined],
    ]);
    expect(fixture.mock.calls.map(([{ role }]) => role)).toEqual([
      "oracle",
      "mutant",
      "oracle",
      "mutant",
      "oracle",
      "mutant",
      "confirmation-oracle",
      "confirmation-baseline",
    ]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
