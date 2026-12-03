import { mkdir, writeFile } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";
import { parseArgs } from "node:util";

import type { z } from "zod";

import {
  ARTIFACT_ROOT,
  activeChildren,
  CLIENT_ROOT,
  COMPAT_ROOT,
  REPO_ROOT,
  candidateSourceDigest,
  command,
  digest,
  fileDigest,
  harnessDigest,
  readJSON,
  writeJSON,
} from "./common";
import { generateCase, generatedCaseSchema, reduceActions } from "./generated";
import { writeInventory, writeRuntimeInventory } from "./inventory";
import {
  type Campaign,
  cleanSuite,
  compactMutationSuite,
  matchingSuites,
  mutationCampaign,
  mutationPlanSchema,
  validSuite,
  validateMutationPlanInventory,
} from "./mutations";
import {
  buildRustExecutable,
  fixtureEnvironmentSchema,
  type ManagedFixture,
  mergeBaselineShards,
  readSuiteReceipt,
  readSuiteShards,
  runSuite,
  startFixture,
  suiteShardDirectory,
} from "./processes";
import { captureReferenceScope, referenceScopeDigest } from "./reference-scope";
import {
  assuranceReport,
  assuranceReportForRuns,
  campaignReceiptSchema,
  executionSchema,
  missingRoutesSchema,
  policySchema,
  shardedExecutionSchema,
} from "./report";

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, async () => {
    for (const child of activeChildren) {
      child.kill("SIGKILL");
    }
    await Promise.allSettled([...activeChildren].map((child) => child.exited));
    process.exit(signal === "SIGINT" ? 130 : 143);
  });
}

const { positionals, values } = parseArgs({
  args: process.argv.slice(2),
  allowPositionals: true,
  strict: true,
  options: {
    tests: { type: "string", multiple: true },
    scenario: { type: "string", multiple: true },
    "fixture-env": { type: "string" },
    budget: { type: "string" },
    jobs: { type: "string" },
    "suite-jobs": { type: "string", default: "1" },
    mutation: { type: "string", multiple: true },
    "mutation-plan": { type: "string" },
    "reference-only": { type: "boolean", default: false },
    "report-only": { type: "boolean", default: false },
    "skip-mutations": { type: "boolean", default: false },
    "focused-mutations-only": { type: "boolean", default: false },
    "verify-exact-status": { type: "boolean", default: false },
    "verify-exact-headers": { type: "boolean", default: false },
    "verify-exact-cookies": { type: "boolean", default: false },
    "verify-exact-json": { type: "boolean", default: false },
    replay: { type: "string" },
    seed: { type: "string" },
    steps: { type: "string" },
    profile: { type: "string" },
    directory: { type: "string" },
    "include-run": { type: "string", multiple: true },
    "record-reference-scope": { type: "boolean", default: false },
    "reference-run": { type: "string" },
    help: { type: "boolean", short: "h" },
  },
});

const verb = positionals[0] ?? "run";

if (values.help) {
  console.log(`Usage: nub run assurance [run|inventory|mutate|generate|replay|shrink|report] [options]
  --tests PATH             Repeat to select paths within tests, environment or process-proofs
  --fixture-env MODE       Environment mode (default: test-flag). See tests/compat/README.md
  --scenario NAME         With --tests, repeat to run exact scenario names
  --budget N              Mutation/reduction budget; untested work stays unresolved
  --jobs N                Independent mutation workers (default: 1)
  --suite-jobs N          Independent fixture pairs for parity and pristine mutation suites (default: 1)
  --mutation ID           Repeat to select exact mutation IDs from inventory/baseline
  --mutation-plan FILE    Focus source mutations on named scenarios. Defaults budget to plan size.
                          JSON: {schemaVersion: 1, inventoryDigest, mutations: [{id, scenarios}]}
                          For run or mutate, without --mutation. Contract scenarios take precedence.
  --reference-only        Two upstream fixtures for harness validation; never Rust evidence
  --report-only           Allow coverage gaps; execution errors still fail
  --skip-mutations        Produce a gap report with mutation evidence missing
  --focused-mutations-only  Replay mutations with a scenario shortlist and leave other gaps open
  --verify-exact-status  Record literal numeric status gates in pristine comparisons
  --verify-exact-headers Record literal header removal gates in pristine comparisons
  --verify-exact-cookies Record observable cookie removal gates in pristine comparisons
  --verify-exact-json     Replay JSON field mutations for complete response assertions
  --seed N --steps N --profile NAME   Generated lifecycle parameters
  --replay FILE           Exact generated case for replay/reduction
  --directory DIRECTORY   Existing assurance run for report (other commands own a new directory)
  --include-run DIRECTORY Include evidence from another run with the same build inputs and backend
  --record-reference-scope  Record a reusable scope for mutate or managed run --skip-mutations
  --reference-run DIRECTORY Attach an exact-scope reference campaign when reporting managed parity

Every run writes its inventory, scenario journal, logs, reproduction files and report.
The default strict exit is nonzero until all in-scope obligations have evidence.`);
  process.exit(0);
}

if (
  positionals.length > 1 ||
  !["run", "inventory", "mutate", "generate", "replay", "shrink", "report"].includes(verb)
) {
  throw new Error("Unknown assurance command; use --help");
}

if (values.scenario && (!values.tests || !["run", "mutate"].includes(verb))) {
  throw new Error("--scenario requires run or mutate with explicit test paths");
}
if (values.scenario?.some((name) => !name.trim())) {
  throw new Error("Scenario names must be nonempty");
}

if (
  values["mutation-plan"] !== undefined &&
  (!["run", "mutate"].includes(verb) || values["skip-mutations"] || values.mutation)
) {
  throw new Error(
    "--mutation-plan requires a mutation campaign and cannot be combined with --mutation",
  );
}
const mutationPlan =
  values["mutation-plan"] === undefined
    ? undefined
    : mutationPlanSchema.parse(await readJSON(resolve(values["mutation-plan"])));
const budget = Number(values.budget ?? mutationPlan?.mutations.length ?? 12);
const jobs = Number(values.jobs ?? "1");
const suiteJobs = Number(values["suite-jobs"]);
if (!Number.isInteger(suiteJobs) || suiteJobs < 1 || suiteJobs > 32) {
  throw new Error("Suite jobs must be an integer from 1 to 32");
}
if (suiteJobs > 1 && !["run", "mutate"].includes(verb)) {
  throw new Error("--suite-jobs requires run or mutate");
}
if (!Number.isInteger(jobs) || jobs < 1 || jobs > 32) {
  throw new Error("Jobs must be an integer from 1 to 32");
}
if (values.jobs && (!["run", "mutate"].includes(verb) || values["skip-mutations"])) {
  throw new Error("--jobs requires a mutation campaign");
}

if (!Number.isInteger(budget) || budget < 1 || budget > 100_000) {
  throw new Error("Budget must be an integer from 1 to 100000");
}

if ((values.directory || values["include-run"] || values["reference-run"]) && verb !== "report") {
  throw new Error(
    "Only report accepts --directory, --include-run, or --reference-run; execution always owns a fresh run",
  );
}

for (const option of [
  "verify-exact-status",
  "verify-exact-headers",
  "verify-exact-cookies",
] as const) {
  if (values[option] && !["run", "mutate"].includes(verb)) {
    throw new Error(`--${option} requires run or mutate`);
  }
}
if (
  values["verify-exact-json"] &&
  (!["run", "mutate"].includes(verb) || values["skip-mutations"])
) {
  throw new Error("--verify-exact-json requires a mutation campaign");
}
if (
  values["focused-mutations-only"] &&
  (!["run", "mutate"].includes(verb) || values["skip-mutations"])
) {
  throw new Error("--focused-mutations-only requires a mutation campaign");
}

if (
  values["record-reference-scope"] &&
  !(
    (verb === "mutate" && !values["skip-mutations"]) ||
    (verb === "run" &&
      values["skip-mutations"] &&
      !values["reference-only"] &&
      !process.env.COMPAT_RUST_EXECUTABLE)
  )
) {
  throw new Error("--record-reference-scope requires mutate or managed run --skip-mutations");
}

type ReceiptRecorder = Parameters<typeof readSuiteReceipt>[1];

async function readCampaignReceipt(directory: string, record?: ReceiptRecorder): Promise<Campaign> {
  const path = join(directory, "mutations.json");
  const raw = await readJSON(path);
  const { pristineShards, confirmation, results, ...metadata } = campaignReceiptSchema.parse(raw);
  record?.(path, raw);
  const baseline = await readSuiteShards(join(directory, "baseline"), pristineShards, record);
  const pristine = confirmation
    ? await readSuiteShards(join(directory, "confirmation"), pristineShards, record)
    : undefined;
  const outcomes: Campaign["results"] = [];
  for (const [index, { execution, ...result }] of results.entries()) {
    outcomes.push(
      execution
        ? {
            ...result,
            execution: compactMutationSuite(
              await readSuiteReceipt(join(directory, `mutation-${index}`), record),
            ),
          }
        : result,
    );
  }
  return { ...metadata, baseline, confirmation: pristine, results: outcomes };
}

async function readExecution(
  directory: string,
  record?: ReceiptRecorder,
): Promise<z.infer<typeof executionSchema>> {
  const path = join(directory, "execution.json");
  const artifact = await readJSON(path);
  if (!artifact || typeof artifact !== "object" || !("baselineShards" in artifact)) {
    if (record) throw new Error("Shared reference evidence requires sharded execution metadata");
    return executionSchema.parse(artifact);
  }
  const { baselineShards, campaignReceipt, ...metadata } = shardedExecutionSchema.parse(artifact);
  record?.(path, artifact);
  const suite = await readSuiteShards(join(directory, "parity"), baselineShards, record);
  const campaign = campaignReceipt
    ? await readCampaignReceipt(join(directory, "campaign"), record)
    : undefined;
  return { ...metadata, suite, campaign };
}

const runId = crypto.randomUUID();

const directory = values.directory
  ? resolve(values.directory)
  : join(ARTIFACT_ROOT, `${new Date().toISOString().replaceAll(":", "-")}-${runId}`);

await mkdir(directory, { recursive: true });
console.log(`Assurance artifacts: ${directory}`);

const policy = policySchema.parse(await readJSON(join(COMPAT_ROOT, "assurance-contracts.json")));
const routeGaps = missingRoutesSchema.parse(
  await readJSON(join(COMPAT_ROOT, "missing-companion-routes.json")),
);

const inventoryPath = join(
  directory,
  verb === "report" ? "current-inventory.json" : "inventory.json",
);

if (verb === "generate") {
  const generated = generateCase(
    Number(values.seed ?? "1"),
    Number(values.steps ?? "12"),
    generatedCaseSchema.shape.profile.parse(values.profile ?? "default"),
  );
  await writeJSON(join(directory, "replay.json"), generated);
  console.log(`Generated ${generated.actions.length} actions: ${join(directory, "replay.json")}`);
} else {
  console.log("Inventorying the pinned upstream source and published runtime...");
  const inventory = await writeInventory(inventoryPath);
  if (mutationPlan) validateMutationPlanInventory(mutationPlan, inventory);
  if (verb === "inventory") {
    console.log(
      JSON.stringify(
        {
          sources: inventory.sources.length,
          surfaces: inventory.surfaces.length,
          mutations: inventory.mutations.length,
          digest: inventory.digest,
        },
        null,
        2,
      ),
    );
  } else if (verb === "report") {
    if (!values.directory) {
      throw new Error("report requires --directory from an existing run");
    }

    const directories = [directory, ...(values["include-run"] ?? []).map((path) => resolve(path))];
    const referenceDirectory = values["reference-run"] && resolve(values["reference-run"]);
    const record = new Map<string, string>();
    const [primary, ...included] = await Promise.all(
      directories.map((path, index) =>
        readExecution(path, index === 0 && referenceDirectory ? () => {} : undefined),
      ),
    );
    const referenceRun = referenceDirectory
      ? await readExecution(referenceDirectory, (path, value) =>
          record.set(relative(referenceDirectory, path), digest(JSON.stringify(value))),
        )
      : undefined;
    if (
      referenceRun &&
      (referenceRun.mode !== "reference-only" ||
        referenceRun.candidate ||
        !referenceRun.referenceScope ||
        !referenceRun.campaign ||
        !cleanSuite(referenceRun.suite) ||
        !matchingSuites(referenceRun.suite, referenceRun.campaign.baseline) ||
        referenceRun.suite.referenceScopeDigest !==
          referenceScopeDigest(referenceRun.referenceScope))
    ) {
      throw new Error("--reference-run requires a completed scoped reference-only campaign");
    }
    const executions = [primary!, ...included] as const;
    const [harness, source] = await Promise.all([
      harnessDigest(),
      executions.some((run) => run.mode === "parity") ? candidateSourceDigest() : undefined,
    ]);
    const evidence = await Promise.all(
      executions.map(async (run, index) => {
        const path = directories[index];
        if (run.suite.harnessDigest !== harness) {
          throw new Error(`Harness changed since execution in ${path}; collect new evidence`);
        }
        if (
          run.mode === "parity" &&
          (!run.candidate ||
            run.candidate.sourceDigest !== source ||
            (run.referenceScope && run.referenceScope.sourceDigest !== source) ||
            (await fileDigest(run.candidate.executable)) !== run.candidate.sha256)
        ) {
          throw new Error(
            `Rust build inputs or tested executable changed in ${path}; collect new parity evidence`,
          );
        }
        if (
          included.length > 0 &&
          (run.mode !== "parity" ||
            !run.candidate?.builtByRun ||
            !run.candidate.backend ||
            run.candidate.backend !== primary?.candidate?.backend)
        ) {
          throw new Error(
            `Combined reports require managed parity runs using the same Rust backend: ${path}`,
          );
        }
        return {
          ...run,
          candidateBuiltByRun: run.candidate?.builtByRun ?? false,
          candidateBackend: run.candidate?.backend,
        };
      }),
    );
    const [first, ...rest] = evidence;
    const report = assuranceReportForRuns(
      inventory,
      policy,
      [first!, ...rest],
      routeGaps,
      referenceRun && {
        scope: referenceRun.referenceScope!,
        controls: referenceRun.controls,
        campaign: referenceRun.campaign!,
        receiptDigest: digest(JSON.stringify([...record.entries()].sort())),
      },
    );
    if (referenceRun && !report.reference) {
      throw new Error(report.errors.join("\n"));
    }
    const reportName = referenceRun
      ? "shared-reference-report.json"
      : included.length
        ? "combined-report.json"
        : "report.json";
    await writeJSON(join(directory, reportName), {
      ...report,
      candidate: primary?.candidate,
      ...(included.length ? { candidates: executions.map((run) => run.candidate) } : {}),
    });
    console.log(JSON.stringify(report.summary, null, 2));
    process.exitCode = report.status === "complete-within-declared-scope" ? 0 : 1;
  } else {
    const paths =
      values.tests ??
      (verb === "replay" || verb === "shrink" ? ["tests/generated/lifecycle.test.ts"] : ["tests"]);

    const roots = new Set(
      paths.map((path) => {
        const root = relative(CLIENT_ROOT, resolve(CLIENT_ROOT, path)).split(sep)[0];
        if (path.startsWith("-") || !["tests", "environment", "process-proofs"].includes(root!)) {
          throw new Error("Scenario paths must be inside tests, environment or process-proofs");
        }
        return root;
      }),
    );
    const environmentSuite = roots.has("environment");
    const processProofSuite = roots.has("process-proofs");
    if (
      (environmentSuite || processProofSuite) &&
      (roots.size > 1 || !["run", "mutate"].includes(verb))
    ) {
      throw new Error(
        "Fixture environment and process proofs need a separate run or mutate campaign",
      );
    }
    if (values["fixture-env"] && !environmentSuite) {
      throw new Error("--fixture-env requires paths under client-tests/environment");
    }
    const fixtureEnvironment = processProofSuite
      ? "oauth-proxy"
      : environmentSuite
        ? fixtureEnvironmentSchema.parse(values["fixture-env"] ?? "test-flag")
        : undefined;

    const runtimeInventoryPath = join(directory, "runtime-inventory.json");
    await writeRuntimeInventory(runtimeInventoryPath, inventory);
    const owned: ManagedFixture[] = [];
    const mode = values["reference-only"] || verb === "mutate" ? "reference-only" : "parity";
    // Both sides use the pristine TypeScript runtime in reference-only mode.
    // Collect discovery during the primary suite and confirm on fresh fixtures after replay.
    const reusePristineBaseline =
      mode === "reference-only" && Boolean(mutationPlan || values["record-reference-scope"]);
    const env: Record<string, string | undefined> = {
      COMPAT_ASSURANCE_FIXTURE_ENVIRONMENT: fixtureEnvironment,
      COMPAT_ASSURANCE_EXACT_STATUS: values["verify-exact-status"] ? "1" : undefined,
      COMPAT_ASSURANCE_EXACT_HEADERS: values["verify-exact-headers"] ? "1" : undefined,
      COMPAT_ASSURANCE_EXACT_COOKIES: values["verify-exact-cookies"] ? "1" : undefined,
    };
    if (values.scenario) {
      env.COMPAT_ASSURANCE_SCENARIOS = JSON.stringify([...new Set(values.scenario)].sort());
    }

    if (values.seed) {
      env.COMPAT_ASSURANCE_SEEDS = values.seed;
    }

    if (values.steps) {
      env.COMPAT_ASSURANCE_STEPS = values.steps;
    }

    if (values.profile) {
      env.COMPAT_ASSURANCE_PROFILES = generatedCaseSchema.shape.profile.parse(values.profile);
    }

    if (values.replay) {
      const replay = generatedCaseSchema.parse(await readJSON(resolve(values.replay)));
      await writeJSON(join(directory, "replay.json"), replay);
      env.COMPAT_ASSURANCE_REPLAY = join(directory, "replay.json");
    }

    if ((verb === "replay" || verb === "shrink") && !env.COMPAT_ASSURANCE_REPLAY) {
      throw new Error(`${verb} requires --replay FILE`);
    }

    const selection = {
      paths,
      shards: suiteJobs,
      environment: env,
    };
    const captureScope = async () =>
      captureReferenceScope(inventory.digest, {
        ...selection,
        replayDigest: env.COMPAT_ASSURANCE_REPLAY
          ? await fileDigest(env.COMPAT_ASSURANCE_REPLAY)
          : undefined,
      });
    const referenceScope = values["record-reference-scope"] ? await captureScope() : undefined;
    const requireScopeUnchanged = async () => {
      if (
        referenceScope &&
        referenceScopeDigest(referenceScope) !== referenceScopeDigest(await captureScope())
      ) {
        throw new Error("Shared reference scope changed during execution");
      }
    };

    try {
      const controlDigest = await harnessDigest();
      console.log("Checking the harness negative controls...");
      const checked = await command(
        ["nub", "exec", "vitest", "run", "harness", "--maxWorkers", "3"],
        { cwd: CLIENT_ROOT, timeoutMs: 240_000 },
      );
      await writeFile(join(directory, "harness-controls.log"), checked.stdout + checked.stderr, {
        mode: 0o600,
      });
      const controls = {
        runId,
        harnessDigest: controlDigest,
        code: checked.code,
        timedOut: checked.timedOut,
      };
      await writeJSON(join(directory, "harness-controls.json"), controls);

      if (checked.code !== 0 || checked.timedOut || controlDigest !== (await harnessDigest())) {
        throw new Error("Harness negative controls failed or changed; see harness-controls.log");
      }

      const parityDirectory = join(directory, "parity");
      const adapterCallbackEvidence =
        mode === "reference-only" || !process.env.COMPAT_RUST_EXECUTABLE;
      const shardDirectory = (index: number) =>
        suiteJobs === 1 ? directory : suiteShardDirectory(parityDirectory, index, suiteJobs);
      const startOracle = async (directory: string) => {
        const fixture = await startFixture({
          directory,
          runId,
          inventoryPath: runtimeInventoryPath,
          role: "oracle",
          instrument: true,
          adapterCallbackEvidence,
          fixtureEnvironment,
          referenceScope,
        });
        owned.push(fixture);
        return fixture;
      };
      const firstOracle = await startOracle(shardDirectory(0));
      let candidate: z.infer<typeof executionSchema>["candidate"];
      let cliTargetDirectory: string | undefined;
      if (mode === "parity") {
        const sourceDigest = await candidateSourceDigest();
        const externalExecutable = process.env.COMPAT_RUST_EXECUTABLE;
        const includesCli = paths.some((path) => {
          const [root, group] = relative(CLIENT_ROOT, resolve(CLIENT_ROOT, path)).split(sep);
          return root === "tests" && (group === undefined || group === "cli");
        });
        if (includesCli && !externalExecutable) {
          console.log("Building the Alibi CLI for subprocess scenarios...");
          cliTargetDirectory = join(
            resolve(REPO_ROOT, process.env.CARGO_TARGET_DIR || "target"),
            "assurance-cli",
            digest(REPO_ROOT),
          );
          const cliBuild = await command(["cargo", "build", "--locked", "--package", "alibi-cli"], {
            cwd: REPO_ROOT,
            env: { CARGO_TARGET_DIR: cliTargetDirectory },
            timeoutMs: 1_800_000,
          });
          if (cliBuild.code !== 0 || cliBuild.timedOut) {
            throw new Error(`Alibi CLI build failed:
${cliBuild.stderr}`);
          }
        }
        const { executable, backend } = externalExecutable
          ? { executable: externalExecutable, backend: undefined }
          : await buildRustExecutable(directory);
        if ((await candidateSourceDigest()) !== sourceDigest) {
          throw new Error("Rust build inputs changed while preparing the fixture");
        }
        candidate = {
          executable,
          sha256: await fileDigest(executable),
          sourceDigest,
          builtByRun: backend !== undefined,
          backend,
        };
      }
      const runShard = async (index: number) => {
        const directory = shardDirectory(index);
        const left = index === 0 ? firstOracle : await startOracle(directory);
        const right = await startFixture({
          directory,
          runId,
          inventoryPath: runtimeInventoryPath,
          role: "candidate",
          instrument: mode === "reference-only",
          adapterCallbackEvidence,
          rustExecutable: candidate?.executable,
          rustBackend: candidate?.backend,
          cliTargetDirectory,
          salesforceControl: candidate ? left.url : undefined,
          fixtureEnvironment,
          referenceScope,
        });
        owned.push(right);
        try {
          const suite = await runSuite({
            directory: suiteJobs === 1 ? parityDirectory : directory,
            runId,
            inventory,
            left,
            right,
            paths,
            env: reusePristineBaseline
              ? {
                  ...env,
                  COMPAT_ASSURANCE_DISCOVER_WIRE: "1",
                  COMPAT_ASSURANCE_EXACT_JSON: values["verify-exact-json"] ? "1" : undefined,
                }
              : env,
            referenceScope,
            ...(suiteJobs > 1 ? { shard: `${index + 1}/${suiteJobs}` } : {}),
          });
          return { left, right, suite };
        } finally {
          if (suiteJobs > 1 || reusePristineBaseline) {
            await Promise.all([left.stop(), right.stop()]);
          }
        }
      };
      const completed = await Promise.allSettled(
        Array.from({ length: suiteJobs }, (_, index) => runShard(index)),
      );
      const [first, ...others] = completed.map((result) => {
        if (result.status === "rejected") throw result.reason;
        return result.value;
      });
      const { left, right, suite: firstSuite } = first!;
      const suite = others.length
        ? mergeBaselineShards(
            firstSuite,
            others.map(({ suite }) => suite),
          )
        : firstSuite;

      if (verb === "shrink") {
        const failed = suite.outcomes.find(
          (outcome) =>
            outcome.status === "failed" &&
            ["comparison", "model", "assertion"].includes(outcome.failure ?? ""),
        );

        if (
          !failed?.signature ||
          !validSuite(suite) ||
          suite.code === 0 ||
          suite.outcomes.length !== 1
        ) {
          throw new Error(
            "Reduction needs one reproducible behavioral failure; see parity/suite.log",
          );
        }

        const original = generatedCaseSchema.parse(await readJSON(env.COMPAT_ASSURANCE_REPLAY!));
        let iteration = 0;
        const reduced = await reduceActions(
          original.actions,
          async (actions) => {
            const trial = join(directory, `reduction-${++iteration}`);
            const path = join(trial, "replay.json");
            await writeJSON(path, { ...original, actions });
            const result = await runSuite({
              directory: trial,
              runId,
              inventory,
              left,
              right,
              paths,
              env: { COMPAT_ASSURANCE_REPLAY: path },
            });
            return (
              validSuite(result) &&
              matchingSuites(suite, result) &&
              result.code !== 0 &&
              result.outcomes.length === 1 &&
              result.outcomes[0]?.signature === failed.signature
            );
          },
          budget,
        );
        await writeJSON(join(directory, "reduced.json"), {
          ...original,
          actions: reduced.actions,
        });
        await writeJSON(join(directory, "reduction.json"), {
          signature: failed.signature,
          attempts: reduced.attempts,
          exhausted: reduced.exhausted,
          originalActions: original.actions.length,
          reducedActions: reduced.actions.length,
        });
        console.log(
          `Reduced ${original.actions.length} actions to ${reduced.actions.length}; ${reduced.attempts} attempts${reduced.exhausted ? " (budget exhausted)" : ""}`,
        );
      } else {
        const executionPath = join(directory, "execution.json");
        const metadata = { mode, candidate, controls, referenceScope };
        const execution = { ...metadata, baselineShards: suiteJobs };
        const requireCandidateUnchanged = async () => {
          if (
            candidate &&
            ((await fileDigest(candidate.executable)) !== candidate.sha256 ||
              (await candidateSourceDigest()) !== candidate.sourceDigest)
          ) {
            throw new Error("Rust build inputs or executable changed during execution");
          }
        };
        await requireCandidateUnchanged();
        await requireScopeUnchanged();
        await writeJSON(executionPath, execution);

        let campaign: Campaign | undefined;

        if (
          (verb === "run" || verb === "mutate") &&
          !values["skip-mutations"] &&
          cleanSuite(suite)
        ) {
          console.log("Baseline evidence saved. Starting mutation replay...");
          const owners = new Map(
            [
              ...Map.groupBy(
                policy.contracts.flatMap((contract) =>
                  contract.mutations.map((id) => ({
                    id,
                    scenarios: contract.scenarios,
                  })),
                ),
                ({ id }) => id,
              ),
            ].map(([id, contracts]) => [id, contracts.flatMap(({ scenarios }) => scenarios)]),
          );
          campaign = await mutationCampaign({
            directory: join(directory, "campaign"),
            runId,
            inventory,
            inventoryPath: runtimeInventoryPath,
            paths,
            budget,
            jobs,
            suiteJobs,
            focusedOnly: values["focused-mutations-only"],
            priority: policy.contracts.flatMap((contract) => contract.mutations),
            owners,
            only: values.mutation,
            mutationPlan,
            pristineBaseline: reusePristineBaseline
              ? { directory: parityDirectory, suite }
              : undefined,
            fixtureEnvironment,
            referenceScope,
            env: {
              ...env,
              COMPAT_ASSURANCE_EXACT_JSON: values["verify-exact-json"] ? "1" : undefined,
            },
          });
          await requireCandidateUnchanged();
          await requireScopeUnchanged();
          await writeJSON(executionPath, { ...execution, campaignReceipt: true });
        }

        const report = assuranceReport(inventory, policy, suite, campaign, mode, {
          controls,
          routeGaps,
          candidateBuiltByRun: candidate?.builtByRun ?? false,
        });

        Object.assign(report, { candidate });
        await writeJSON(join(directory, "report.json"), report);
        console.log(
          JSON.stringify(
            { status: report.status, ...report.summary, errors: report.errors },
            null,
            2,
          ),
        );
        const executionOK =
          cleanSuite(suite) &&
          (!campaign ||
            (!campaign.errors.length &&
              campaign.results.every((result) => result.status !== "inconclusive")));
        process.exitCode = values["report-only"]
          ? executionOK
            ? 0
            : 1
          : report.status === "complete-within-declared-scope"
            ? 0
            : 1;
      }
    } finally {
      for (const fixture of owned.reverse()) {
        await fixture.stop();
      }
    }
  }
}
