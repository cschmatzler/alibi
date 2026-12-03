import { constants } from "node:fs";
import { copyFile, mkdir } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

import { z } from "zod";

import { CLIENT_ROOT, writeJSON } from "./common";
import { exactJsonDetections, exactJsonPairSchema } from "./exact-json";
import type { Inventory, SourceMutation } from "./inventory";
import {
  type FixtureEnvironment,
  type ManagedFixture,
  mergeBaselineShards,
  runSuite,
  type SuiteResult,
  startFixture,
  suiteShardDirectory,
} from "./processes";
import type { ReferenceScope } from "./reference-scope";
import { type WireMutation, wireMutationSchema } from "./wire";

export type Mutation = (SourceMutation & { kind: "source" }) | WireMutation;

const planName = z.string().refine((value) => value.trim().length > 0, "Expected a nonempty name");

export const mutationPlanSchema = z
  .object({
    schemaVersion: z.literal(1),
    inventoryDigest: z.string().regex(/^[a-f0-9]{64}$/),
    mutations: z
      .array(z.strictObject({ id: planName, scenarios: z.array(planName).min(1) }))
      .min(1),
  })
  .strict()
  .superRefine(({ mutations }, ctx) => {
    const ids = new Set<string>();
    for (const [index, { id, scenarios }] of mutations.entries()) {
      if (ids.has(id)) {
        ctx.addIssue({
          code: "custom",
          path: ["mutations", index, "id"],
          message: `Duplicate mutation: ${id}`,
        });
      }
      ids.add(id);
      if (new Set(scenarios).size !== scenarios.length) {
        ctx.addIssue({
          code: "custom",
          path: ["mutations", index, "scenarios"],
          message: `Duplicate scenario for mutation: ${id}`,
        });
      }
    }
  });

type MutationPlan = z.infer<typeof mutationPlanSchema>;

export function validateMutationPlanInventory(plan: MutationPlan, inventory: Inventory) {
  if (plan.inventoryDigest !== inventory.digest) {
    throw new Error("Mutation plan inventory digest is stale");
  }
  const known = new Set(inventory.mutations.map(({ id }) => id));
  const unknown = plan.mutations.filter(({ id }) => !known.has(id)).map(({ id }) => id);
  if (unknown.length) {
    throw new Error(`Mutation plan names unknown source mutations: ${unknown.join(", ")}`);
  }
}

export function mutationPlanOwners(
  plan: MutationPlan,
  registered: readonly string[],
  policyOwners: ReadonlyMap<string, readonly string[]>,
) {
  const names = new Set(registered);
  return new Map(
    plan.mutations.map(({ id, scenarios }) => {
      const unknown = scenarios.filter((name) => !names.has(name));
      if (unknown.length) {
        throw new Error(
          `Mutation plan scenarios are not registered for ${id}: ${unknown.join(", ")}`,
        );
      }
      const required = policyOwners.get(id);
      const selected = required
        ? [...new Set(required.filter((name) => names.has(name)))]
        : scenarios;
      if (!selected.length) {
        throw new Error(`Mutation plan has no registered policy owner for ${id}`);
      }
      return [id, selected];
    }),
  );
}

export type Verdict = {
  id: string;
  kind: Mutation["kind"];
  status: "killed" | "survived" | "not-reached" | "no-change" | "inconclusive";
  killingScenarios: string[];
  reason?: string;
  execution?: SuiteResult;
};

export type Campaign = {
  schemaVersion: 1;
  runId: string;
  inventoryDigest: string;
  baseline: SuiteResult;
  confirmation?: SuiteResult;
  universe: string[];
  selected: string[];
  scenarioOwners?: Record<string, string[]>;
  results: Verdict[];
  notRun: string[];
  errors: string[];
};

export function compactMutationSuite(suite: SuiteResult): SuiteResult {
  return {
    ...suite,
    wireCandidates: [],
    outcomes: suite.outcomes.map((outcome) => {
      const peer = outcome.coverage.Rust;
      return {
        ...outcome,
        coverage: peer?.mutationHits ? { Rust: { ...peer, hits: {}, loaded: [] } } : {},
      };
    }),
  };
}

export function cleanSuite(suite: SuiteResult): boolean {
  return (
    validSuite(suite) &&
    suite.code === 0 &&
    suite.outcomes.every(
      ({ status, coverage }) =>
        status === "passed" &&
        !coverage.TS?.mutationCountersOnly &&
        !coverage.Rust?.mutationCountersOnly,
    )
  );
}

export function validSuite(suite: SuiteResult): boolean {
  return (
    suite.complete &&
    !suite.timedOut &&
    !suite.errors.length &&
    suite.registered.length > 0 &&
    new Set(suite.registered).size === suite.registered.length &&
    new Set(suite.outcomes.map((outcome) => outcome.name)).size === suite.outcomes.length &&
    JSON.stringify([...suite.registered].sort()) ===
      JSON.stringify(suite.outcomes.map((outcome) => outcome.name).sort())
  );
}

export function matchingSuites(left: SuiteResult, right: SuiteResult): boolean {
  if (
    left.runId !== right.runId ||
    left.inventoryDigest !== right.inventoryDigest ||
    left.harnessDigest !== right.harnessDigest ||
    left.registered.length !== right.registered.length ||
    JSON.stringify([...left.registered].sort()) !== JSON.stringify([...right.registered].sort())
  ) {
    return false;
  }
  const leftOutcomes = new Map(left.outcomes.map((outcome) => [outcome.name, outcome]));
  return right.outcomes.every(({ name, file, pinnedTests, status }) => {
    const expected = leftOutcomes.get(name);
    return (
      (expected?.file === undefined || file === expected.file) &&
      (status === "failed" || JSON.stringify(pinnedTests) === JSON.stringify(expected?.pinnedTests))
    );
  });
}

/** Use the baseline's actual Vitest file for each owner. Missing provenance keeps the original filters. */
export function focusedReplayPaths(baseline: SuiteResult, names: readonly string[]): string[] {
  const filesByName = new Map(baseline.outcomes.map(({ name, file }) => [name, file]));
  const selected: string[] = [];
  for (const name of names) {
    const file = filesByName.get(name);
    if (!file || isAbsolute(file) || !file.endsWith(".test.ts")) return baseline.paths;
    const normalized = relative(CLIENT_ROOT, resolve(CLIENT_ROOT, file));
    if (normalized !== file || normalized.startsWith(`..${sep}`)) return baseline.paths;
    selected.push(file);
  }
  return selected.length ? [...new Set(selected)] : baseline.paths;
}

/** A shortlist is only a way to find an observable failure sooner. */
export function planMutationScenarios(
  inventory: Inventory,
  baseline: SuiteResult,
  selected: readonly Mutation[],
  owners: ReadonlyMap<string, readonly string[]> = new Map(),
): ReadonlyMap<string, string[]> {
  if (baseline.registered.length < 2) return new Map();
  const locations = Map.groupBy(
    selected.filter((item) => item.kind === "source"),
    ({ source, line }) => `${source}:${line}`,
  );
  const sourceIds = new Map(
    inventory.surfaces
      .filter(({ kind }) => kind === "branch" || kind === "function")
      .flatMap(({ id, source, line }) => {
        const mutations = locations.get(`${source}:${line}`);
        return mutations ? [[id, mutations] as const] : [];
      }),
  );
  const plans = new Map<string, Set<string>>();
  const registered = new Set(baseline.registered);
  const add = (id: string, name: string) => {
    let names = plans.get(id);
    if (!names) {
      names = new Set();
      plans.set(id, names);
    }
    if (names.size < 3) names.add(name);
  };
  for (const { name, coverage } of baseline.outcomes) {
    for (const [anchor, hits] of Object.entries(coverage.TS?.hits ?? {})) {
      if (hits > 0) {
        for (const mutation of sourceIds.get(anchor) ?? []) add(mutation.id, name);
      }
    }
  }
  const wireMutations = selected.filter((mutation) => mutation.kind === "wire");
  if (wireMutations.length) {
    const wireIds = new Set(wireMutations.map(({ id }) => id));
    for (const { id, scenario } of wireMutations) {
      if (registered.has(scenario)) add(id, scenario);
    }
    // Independent files may observe the same target. Keep their successful
    // witnesses as well as the one retained in the deduplicated inventory.
    for (const raw of baseline.wireCandidates) {
      const receipt = raw as Partial<WireMutation> | null | undefined;
      if (
        receipt?.kind === "wire" &&
        typeof receipt.id === "string" &&
        wireIds.has(receipt.id) &&
        typeof receipt.scenario === "string" &&
        registered.has(receipt.scenario)
      ) {
        add(receipt.id, receipt.scenario);
      }
    }
  }
  for (const { id } of selected) {
    const required = owners.get(id)?.filter((name) => registered.has(name));
    if (required?.length) plans.set(id, new Set(required));
  }
  return new Map(
    [...plans]
      .filter(([, scenarios]) => scenarios.size < baseline.registered.length)
      .map(([id, scenarios]) => [id, [...scenarios]]),
  );
}

/** Execution failure, a changed input, and a caught regression are different evidence. */
export function classifyMutation(
  mutation: Mutation,
  baseline: SuiteResult,
  candidate: SuiteResult,
  focusedScenarios?: string[],
): Verdict {
  const verdict: Verdict = {
    id: mutation.id,
    kind: mutation.kind,
    status: "inconclusive",
    killingScenarios: [],
  };

  const full = matchingSuites(baseline, candidate);
  const focused =
    focusedScenarios?.length &&
    focusedScenarios.every((name) => baseline.registered.includes(name)) &&
    matchingSuites({ ...baseline, registered: focusedScenarios }, candidate);
  if (!cleanSuite(baseline) || !validSuite(candidate) || (!full && !focused)) {
    return {
      ...verdict,
      reason: "Baseline, execution, or scenario-set integrity failed",
    };
  }

  const reached = new Set<string>();
  const changed = new Set<string>();

  if (mutation.kind === "source") {
    for (const outcome of candidate.outcomes) {
      const coverage = outcome.coverage.Rust;
      if (
        coverage?.mutation === mutation.id &&
        coverage.runId === candidate.runId &&
        coverage.inventoryDigest === candidate.inventoryDigest &&
        coverage.scenario === outcome.name &&
        coverage.mutationHits > 0
      ) {
        reached.add(outcome.name);
        changed.add(outcome.name);
      }
    }
  } else {
    for (const raw of candidate.wireReceipts) {
      const receipt = raw as {
        id?: unknown;
        scenario?: unknown;
        changed?: unknown;
      };
      if (receipt.id === mutation.id && typeof receipt.scenario === "string") {
        reached.add(receipt.scenario);
        if (receipt.changed === true) {
          changed.add(receipt.scenario);
        }
      }
    }
  }

  const failures = candidate.outcomes.filter((outcome) => outcome.status === "failed");

  if (
    failures.some(
      (outcome) =>
        outcome.phase !== "Rust" ||
        !["comparison", "assertion", "model"].includes(outcome.failure ?? "") ||
        !changed.has(outcome.name),
    )
  ) {
    return {
      ...verdict,
      reason: "Failure was not a behavioral assertion in a scenario that reached the mutation",
    };
  }

  if (failures.length) {
    return {
      ...verdict,
      status: "killed",
      killingScenarios: failures.map((outcome) => outcome.name),
    };
  }

  if (!full) {
    return { ...verdict, reason: "Focused replay did not detect the mutation" };
  }

  if (candidate.code !== 0) {
    return {
      ...verdict,
      reason: "Test runner failed without a recorded behavioral failure",
    };
  }

  return {
    ...verdict,
    status: changed.size ? "survived" : reached.size ? "no-change" : "not-reached",
  };
}

async function copySuiteReceipt(from: string, to: string) {
  await mkdir(to, { recursive: true });
  await Promise.all(
    ["suite.json", "events.jsonl"].map((file) =>
      copyFile(join(from, file), join(to, file), constants.COPYFILE_FICLONE),
    ),
  );
}

export async function mutationCampaign(options: {
  directory: string;
  runId: string;
  inventory: Inventory;
  inventoryPath: string;
  paths: string[];
  budget: number;
  jobs?: number;
  suiteJobs: number;
  focusedOnly?: boolean;
  priority: string[];
  owners: ReadonlyMap<string, readonly string[]>;
  only?: string[];
  mutationPlan?: MutationPlan;
  pristineBaseline?: { directory: string; suite: SuiteResult };
  fixtureEnvironment?: FixtureEnvironment;
  referenceScope?: ReferenceScope;
  env?: Record<string, string | undefined>;
}): Promise<Campaign> {
  const focusedOnly = Boolean(options.focusedOnly || options.mutationPlan);
  const explicitIds = options.mutationPlan?.mutations.map(({ id }) => id) ?? options.only;
  const owned: ManagedFixture[] = [];
  const start = async (directory: string, role: string) => {
    const fixture = await startFixture({
      ...options,
      directory,
      role,
      instrument: true,
    });
    owned.push(fixture);
    return fixture;
  };
  const runPristine = async (phase: "baseline" | "confirmation") => {
    const discovering = phase === "baseline";
    const outputs = await Promise.allSettled(
      Array.from({ length: options.suiteJobs }, async (_, index) => {
        const directory = suiteShardDirectory(
          join(options.directory, phase),
          index,
          options.suiteJobs,
        );
        const [oracle, comparison] = await Promise.allSettled([
          start(directory, discovering ? "oracle" : "confirmation-oracle"),
          start(directory, discovering ? "baseline" : "confirmation-baseline"),
        ]);
        try {
          if (oracle.status === "rejected") throw oracle.reason;
          if (comparison.status === "rejected") throw comparison.reason;
          return await runSuite({
            ...options,
            directory,
            left: oracle.value,
            right: comparison.value,
            ...(options.suiteJobs > 1 && { shard: `${index + 1}/${options.suiteJobs}` }),
            env: { ...options.env, COMPAT_ASSURANCE_DISCOVER_WIRE: discovering ? "1" : undefined },
          });
        } finally {
          await Promise.all(
            [oracle, comparison].flatMap((fixture) =>
              fixture.status === "fulfilled" ? [fixture.value.stop()] : [],
            ),
          );
        }
      }),
    );
    const [first, ...rest] = outputs.map((output) => {
      if (output.status === "rejected") throw output.reason;
      return output.value;
    });
    return rest.length ? mergeBaselineShards(first!, rest) : first!;
  };
  try {
    const baseline = options.pristineBaseline?.suite ?? (await runPristine("baseline"));
    const explicitOwners = options.mutationPlan
      ? mutationPlanOwners(options.mutationPlan, baseline.registered, options.owners)
      : options.owners;
    if (options.pristineBaseline) {
      const { directory } = options.pristineBaseline;
      await Promise.all(
        Array.from({ length: options.suiteJobs }, (_, index) =>
          copySuiteReceipt(
            suiteShardDirectory(directory, index, options.suiteJobs),
            suiteShardDirectory(join(options.directory, "baseline"), index, options.suiteJobs),
          ),
        ),
      );
    }
    const candidates: Mutation[] = [
      ...options.inventory.mutations.map((mutation) => ({
        ...mutation,
        kind: "source" as const,
      })),
      ...baseline.wireCandidates.map((value) => wireMutationSchema.parse(value)),
    ];
    const byId = new Map(candidates.map((candidate) => [candidate.id, candidate]));
    // Reserve process replays for mutations without a complete baseline assertion.
    // The report still requires independent confirmation before crediting these.
    const assertedWire =
      !explicitIds && cleanSuite(baseline) && baseline.exactJsonPairs?.length
        ? exactJsonDetections(
            candidates.filter((candidate) => candidate.kind === "wire"),
            baseline.exactJsonPairs.map((pair) => exactJsonPairSchema.parse(pair)),
            baseline.runId,
            new Set(baseline.registered),
          )
        : new Map();
    const wanted = explicitIds ?? [
      ...options.priority.filter((id) => byId.has(id)),
      ...candidates
        .filter((candidate) => candidate.kind === "wire")
        .map((candidate) => candidate.id),
      ...candidates
        .filter((candidate) => candidate.kind === "source")
        .map((candidate) => candidate.id),
    ];
    const unknown = wanted.filter((id) => !byId.has(id));

    if (unknown.length) {
      throw new Error(`Mutation identifiers do not exist in this inventory: ${unknown.join(", ")}`);
    }

    const pending = [...new Set(wanted)].filter((id) => !assertedWire.has(id));
    const planned =
      focusedOnly && !options.mutationPlan ? pending : pending.slice(0, options.budget);
    const registered = new Set(baseline.registered);
    const owners = new Map(
      planned.flatMap((id) => {
        const names = [...new Set(explicitOwners.get(id)?.filter((name) => registered.has(name)))];
        return names.length ? [[id, names] as const] : [];
      }),
    );
    const baselineClean = cleanSuite(baseline);
    const replayPlan = baselineClean
      ? planMutationScenarios(
          options.inventory,
          baseline,
          planned.map((id) => byId.get(id)!),
          owners,
        )
      : new Map<string, string[]>();
    // A plan can explicitly require all registered scenarios. Run that exact
    // set once, even though the shortlist planner has nothing to narrow.
    const selected =
      focusedOnly && !options.mutationPlan
        ? planned.filter((id) => replayPlan.has(id)).slice(0, options.budget)
        : planned;
    const selectedIds = new Set(selected);
    const campaign: Campaign = {
      schemaVersion: 1,
      runId: options.runId,
      inventoryDigest: options.inventory.digest,
      baseline,
      universe: [...byId.keys()],
      selected,
      scenarioOwners: Object.fromEntries([...owners].filter(([id]) => selectedIds.has(id))),
      results: [],
      notRun: [...byId.keys()].filter((id) => !selectedIds.has(id)),
      errors: [],
    };

    if (!baselineClean) {
      campaign.errors.push(
        "Pristine upstream baseline failed; mutation results cannot be credited",
      );
      campaign.notRun = campaign.universe;
    } else {
      const runMutation = async (index: number, id: string): Promise<Verdict> => {
        const mutation = byId.get(id)!;
        const directory = join(options.directory, `mutation-${index}`);
        console.log(`Mutation ${index + 1}/${selected.length}: ${id}`);

        try {
          const wirePath = join(directory, "wire.json");
          if (mutation.kind === "wire") {
            await writeJSON(wirePath, mutation);
          }

          const execute = async (output: string, focused?: string[]) => {
            const mutationCountersOnly = mutation.kind === "source";
            // Both sides start cold for each attempt, including a full replay
            // after a focused attempt changes process-wide state.
            const fixtureOptions = {
              ...options,
              directory: output,
              instrument: true,
              mutationCountersOnly,
              adapterCallbackEvidence: mutation.kind === "wire",
            };
            const [oracle, candidate] = await Promise.allSettled([
              startFixture({ ...fixtureOptions, role: "oracle" }),
              startFixture({
                ...fixtureOptions,
                role: mutation.kind === "source" ? "mutant" : "baseline",
                sourceMutation:
                  mutation.kind === "source"
                    ? { inventoryDigest: options.inventory.digest, mutation }
                    : undefined,
              }),
            ]);
            try {
              if (oracle.status === "rejected") throw oracle.reason;
              if (candidate.status === "rejected") throw candidate.reason;
              return await runSuite({
                ...options,
                directory: output,
                paths: focused ? focusedReplayPaths(baseline, focused) : options.paths,
                left: oracle.value,
                right: candidate.value,
                mutationCountersOnly,
                env: {
                  ...options.env,
                  ...(focused ? { COMPAT_ASSURANCE_SCENARIOS: JSON.stringify(focused) } : {}),
                  COMPAT_ASSURANCE_WIRE_MUTATION: mutation.kind === "wire" ? wirePath : undefined,
                  COMPAT_ASSURANCE_EXACT_JSON: undefined,
                  COMPAT_ASSURANCE_EXACT_STATUS: undefined,
                  COMPAT_ASSURANCE_EXACT_HEADERS: undefined,
                  COMPAT_ASSURANCE_EXACT_COOKIES: undefined,
                },
              });
            } finally {
              await Promise.all(
                [oracle, candidate].flatMap((fixture) =>
                  fixture.status === "fulfilled" ? [fixture.value.stop()] : [],
                ),
              );
            }
          };
          const focusedScenarios = replayPlan.get(id);
          const focusDirectory = focusedOnly ? directory : join(directory, "focused");
          if (focusedScenarios) {
            const suite = await execute(focusDirectory, focusedScenarios);
            const verdict = classifyMutation(mutation, baseline, suite, focusedScenarios);
            if (focusedOnly || verdict.status === "killed") {
              if (!focusedOnly) {
                await copySuiteReceipt(focusDirectory, directory);
              }
              return { ...verdict, execution: compactMutationSuite(suite) };
            }
          }
          const suite = await execute(directory);
          // Classification uses mutation counters and failure evidence. Branch
          // hit maps remain in the journal linked from the suite receipt.
          return {
            ...classifyMutation(mutation, baseline, suite),
            execution: compactMutationSuite(suite),
          };
        } catch (error) {
          return {
            id,
            kind: mutation.kind,
            status: "inconclusive",
            killingScenarios: [],
            reason: error instanceof Error ? error.message : String(error),
          };
        }
      };

      const count = Math.min(options.jobs ?? 1, selected.length);
      const completed = new Map<number, Verdict>();
      const worker = async (slot: number) => {
        for (let index = slot; index < selected.length; index += count) {
          const result = await runMutation(index, selected[index]!);
          completed.set(index, result);
          const { execution, ...verdict } = result;
          // suite.json already holds the execution. Keep incremental verdicts
          // small even when baseline discovery finds hundreds of thousands of mutations.
          await writeJSON(join(options.directory, `mutation-${index}`, "verdict.json"), {
            ...verdict,
            ...(execution ? { suite: "suite.json" } : {}),
          });
        }
      };
      const workers = await Promise.allSettled(
        Array.from({ length: count }, (_value, slot) => worker(slot)),
      );
      for (const [slot, result] of workers.entries()) {
        if (result.status === "rejected") {
          campaign.errors.push(`Mutation worker ${slot + 1} failed: ${String(result.reason)}`);
        }
      }
      campaign.results = selected.map(
        (id, index) =>
          completed.get(index) ?? {
            id,
            kind: byId.get(id)!.kind,
            status: "inconclusive",
            killingScenarios: [],
            reason: "The worker did not finish this mutation",
          },
      );

      // Confirm on fresh processes because scenarios can change module-level
      // state that resetting fixture records cannot clear.
      campaign.confirmation = await runPristine("confirmation");
      if (!cleanSuite(campaign.confirmation) || !matchingSuites(baseline, campaign.confirmation)) {
        campaign.errors.push("Pristine confirmation failed; apparent detections are inconclusive");
        campaign.results = campaign.results.map((result) =>
          result.status === "killed"
            ? {
                ...result,
                status: "inconclusive",
                reason: "Pristine confirmation failed",
              }
            : result,
        );
      }
    }

    const { baseline: _baseline, confirmation, results, ...metadata } = campaign;
    await writeJSON(join(options.directory, "mutations.json"), {
      ...metadata,
      pristineShards: options.suiteJobs,
      confirmation: confirmation !== undefined,
      results: results.map(({ execution, ...result }) => ({
        ...result,
        execution: execution !== undefined,
      })),
    });
    return campaign;
  } finally {
    for (const fixture of owned.reverse()) {
      await fixture.stop();
    }
  }
}
