import { z } from "zod";

import {
  adapterCallbackCases,
  adapterCallbackReceipt,
  adapterCallbackScenario,
  adapterCallbackScenarioFile,
} from "../../../reference-server/fixtures/adapter-callbacks";
import { digest, upstreamPin } from "./common";
import { controlFlowArms } from "./control-flow";
import { coverageSchema } from "./evidence";
import { exactJsonDetections, exactJsonPairSchema } from "./exact-json";
import { confirmedExactTransportDetections } from "./exact-transport";
import {
  exportAliasEdges,
  matchingOptionDeclarations,
  type Inventory,
  type Source,
  type Surface,
} from "./inventory";
import {
  type Campaign,
  classifyMutation,
  cleanSuite,
  type Mutation,
  matchingSuites,
  planMutationScenarios,
} from "./mutations";
import { type SuiteResult, suiteSchema } from "./processes";
import { type ReferenceScope, referenceScopeDigest, referenceScopeSchema } from "./reference-scope";
import { createAuthClientWitness } from "./sdk-export";
import { pendingWireCookieSchema, wireMutationSchema, type PendingWireCookie } from "./wire";

const reason = z.string().min(12);
export const missingRoutesSchema = z.record(
  z.string(),
  z.array(z.string().regex(/^[A-Z]+ \/\S+$/)).nonempty(),
);

export const policySchema = z
  .object({
    schemaVersion: z.literal(1),
    upstreamVersion: z.literal(upstreamPin.version),
    commit: z.literal(upstreamPin.commit),
    excludedPackages: z.array(z.object({ package: z.string(), reason }).strict()),
    excludedSurfaces: z.array(z.object({ id: z.string(), reason }).strict()),
    equivalentMutations: z.array(z.object({ id: z.string(), reason }).strict()),
    contracts: z.array(
      z
        .object({
          id: z.string(),
          claim: reason,
          upstream: z
            .array(
              z.union([
                z.object({ id: z.string().min(1) }).strict(),
                z
                  .object({
                    source: z.string(),
                    kind: z.enum([
                      "package",
                      "source-file",
                      "export",
                      "option",
                      "upstream-test",
                      "test-file",
                      "branch",
                      "function",
                      "unmeasured-control-flow",
                    ]),
                    name: z.string(),
                  })
                  .strict(),
              ]),
            )
            .min(1),
          scenarios: z.array(z.string()).min(1),
          mutations: z.array(z.string()).min(1),
        })
        .strict(),
    ),
  })
  .strict();

export type Policy = z.infer<typeof policySchema>;

const verdictSchema = z
  .object({
    id: z.string(),
    kind: z.enum(["wire", "source"]),
    status: z.enum(["killed", "survived", "not-reached", "no-change", "inconclusive"]),
    killingScenarios: z.array(z.string()),
    reason: z.string().optional(),
    execution: suiteSchema.optional(),
  })
  .strict();

export const campaignSchema = z
  .object({
    schemaVersion: z.literal(1),
    runId: z.string(),
    inventoryDigest: z.string(),
    baseline: suiteSchema,
    confirmation: suiteSchema.optional(),
    universe: z.array(z.string()),
    selected: z.array(z.string()),
    scenarioOwners: z.record(z.string().min(1), z.array(z.string().min(1)).min(1)).optional(),
    results: z.array(verdictSchema),
    notRun: z.array(z.string()),
    errors: z.array(z.string()),
  })
  .strict();

export const campaignReceiptSchema = campaignSchema
  .omit({ baseline: true, confirmation: true, results: true })
  .extend({
    pristineShards: z.number().int().min(1).max(32),
    confirmation: z.boolean(),
    results: z.array(verdictSchema.extend({ execution: z.boolean() })),
  });

export const controlsSchema = z
  .object({
    runId: z.string(),
    harnessDigest: z.string(),
    code: z.number().int(),
    timedOut: z.boolean(),
  })
  .strict();

export const executionSchema = z
  .object({
    suite: suiteSchema,
    campaign: campaignSchema.optional(),
    controls: controlsSchema,
    referenceScope: referenceScopeSchema.optional(),
    mode: z.enum(["parity", "reference-only"]),
    candidate: z
      .object({
        executable: z.string(),
        sha256: z.string(),
        sourceDigest: z.string(),
        builtByRun: z.boolean().default(false),
        backend: z.enum(["sqlx", "seaorm"]).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export const shardedExecutionSchema = executionSchema.omit({ suite: true, campaign: true }).extend({
  baselineShards: z.number().int().min(1).max(32),
  campaignReceipt: z.literal(true).optional(),
});

type EvidenceRun = {
  suite: SuiteResult;
  campaign?: Campaign;
  mode: "parity" | "reference-only";
  controls?: z.infer<typeof controlsSchema>;
  candidateBuiltByRun?: boolean;
  candidateBackend?: NonNullable<z.infer<typeof executionSchema>["candidate"]>["backend"];
  referenceScope?: ReferenceScope;
};

export type SharedReference = {
  scope: ReferenceScope;
  controls: z.infer<typeof controlsSchema>;
  campaign: Campaign;
  receiptDigest: string;
};

function validSdkExport(
  inventory: Inventory,
  suite: SuiteResult,
  outcome: SuiteResult["outcomes"][number],
  sources: ReadonlyMap<string, Source>,
  surfaces: ReadonlyMap<string, Surface>,
  aliases: ReadonlyMap<string, Set<string>>,
) {
  const expected = createAuthClientWitness;
  const receipt = outcome.sdkExport;
  if (!receipt || outcome.name !== expected.scenario || outcome.file !== expected.file)
    return false;

  const entrypoint = sources.get(expected.source);
  const binding = sources.get(expected.bindingSource);
  const declaration = surfaces.get(expected.id);
  const invocation = surfaces.get(expected.invocation);
  const manifest = sources.get("npm:better-auth/package.json");
  if (
    receipt.id !== expected.id ||
    receipt.binding !== expected.binding ||
    entrypoint?.origin !== "published" ||
    binding?.origin !== "published" ||
    !manifest?.entrypoints?.["./client"]?.runtime.includes(entrypoint.path) ||
    receipt.sourceSha256 !== entrypoint.sha256 ||
    receipt.bindingSha256 !== binding.sha256 ||
    declaration?.kind !== "export" ||
    declaration.source !== entrypoint.id ||
    !aliases.get(receipt.id)?.has(receipt.binding) ||
    invocation?.kind !== "function" ||
    invocation.name !== declaration.name ||
    invocation.source !== binding.id ||
    JSON.stringify(receipt.requests) !== JSON.stringify(expected.requests)
  ) {
    return false;
  }

  return [outcome.coverage.TS, outcome.coverage.Rust].every(
    (coverage) =>
      coverage?.runId === suite.runId &&
      coverage.inventoryDigest === inventory.digest &&
      coverage.version === inventory.version &&
      coverage.scenario === outcome.name &&
      coverage.mutation === null &&
      coverage.mutationHits === 0 &&
      coverage.loaded.includes(entrypoint.id) &&
      coverage.loaded.includes(binding.id) &&
      coverage.loaded.every((id) => sources.has(id)) &&
      Object.keys(coverage.hits).every((id) => surfaces.has(id)) &&
      (coverage.hits[invocation.id] ?? 0) > 0,
  );
}

function validateRun(
  inventory: Inventory,
  sources: ReadonlyMap<string, Source>,
  surfaces: ReadonlyMap<string, Surface>,
  sourceCandidates: ReadonlyMap<string, Mutation>,
  { suite: rawSuite, campaign: rawCampaign, controls, mode }: EvidenceRun,
  managedTransportSuite?: SuiteResult,
) {
  const suite = suiteSchema.parse(rawSuite);
  const campaign = rawCampaign && campaignSchema.parse(rawCampaign);
  const errors: string[] = [];

  if (
    !controls ||
    controls.runId !== suite.runId ||
    controls.harnessDigest !== suite.harnessDigest ||
    controls.code !== 0 ||
    controls.timedOut
  ) {
    errors.push("Missing, stale or failing harness negative controls");
  }

  if (
    inventory.version !== upstreamPin.version ||
    inventory.commit !== upstreamPin.commit ||
    suite.inventoryDigest !== inventory.digest
  ) {
    errors.push("Source inventory or execution evidence is stale");
  }

  if (!cleanSuite(suite)) {
    errors.push("Compatibility execution was incomplete or had failures", ...suite.errors);
  }

  const hits = new Set<string>();

  for (const outcome of suite.outcomes) {
    if (outcome.status !== "passed") {
      continue;
    }

    const parsed = coverageSchema.safeParse(outcome.coverage.TS);

    if (!parsed.success) {
      errors.push(`${outcome.name}: missing valid upstream branch evidence`);
      continue;
    }

    const coverage = parsed.data;

    if (
      coverage.runId !== suite.runId ||
      coverage.inventoryDigest !== inventory.digest ||
      coverage.version !== inventory.version ||
      coverage.scenario !== outcome.name ||
      coverage.mutation !== null ||
      !coverage.loaded.length ||
      coverage.loaded.some((id) => !sources.has(id))
    ) {
      errors.push(`${outcome.name}: mismatched upstream branch evidence`);
      continue;
    }

    for (const [id, count] of Object.entries(coverage.hits)) {
      if (!surfaces.has(id)) {
        errors.push(`Unknown coverage surface: ${id}`);
      } else if (count > 0) {
        hits.add(id);
      }
    }
  }

  const candidates = new Map(sourceCandidates);
  const pendingCookieMutations = new Map<string, PendingWireCookie>();
  for (const phase of campaign ? [suite, campaign.baseline] : [suite]) {
    const registered = new Set(phase.registered);
    for (const raw of phase.pendingWireCookies ?? []) {
      const parsed = pendingWireCookieSchema.safeParse(raw);
      if (!parsed.success || !registered.has(parsed.data.scenario)) {
        errors.push("Invalid pending cookie mutation evidence");
        continue;
      }
      const { method, route, scenario, occurrence, operator, ordinal } = parsed.data;
      const id = `pending-cookie:${digest(JSON.stringify([method, route, scenario, occurrence, operator, ordinal])).slice(0, 24)}`;
      pendingCookieMutations.set(id, parsed.data);
    }
  }
  const suiteValid = errors.length === 0;

  // The candidate artifact cannot shrink the independently established denominator.
  if (campaign) {
    for (const raw of campaign.baseline.wireCandidates) {
      const candidate = wireMutationSchema.parse(raw);
      candidates.set(candidate.id, candidate);
    }
  }

  const equalSet = (left: string[], right: string[]) =>
    new Set(left).size === left.length &&
    JSON.stringify([...left].sort()) === JSON.stringify([...right].sort());
  let campaignValid =
    !!campaign &&
    campaign.inventoryDigest === inventory.digest &&
    campaign.runId === suite.runId &&
    cleanSuite(campaign.baseline) &&
    matchingSuites(suite, campaign.baseline) &&
    !!campaign.confirmation &&
    cleanSuite(campaign.confirmation) &&
    matchingSuites(suite, campaign.confirmation) &&
    !campaign.errors.length;

  if (campaign) {
    const selected = new Set(campaign.selected);
    const registered = new Set(campaign.baseline.registered);
    const scenarioOwners = new Map(Object.entries(campaign.scenarioOwners ?? {}));
    for (const [id, names] of scenarioOwners) {
      if (
        !selected.has(id) ||
        new Set(names).size !== names.length ||
        names.some((name) => !registered.has(name))
      ) {
        campaignValid = false;
      }
    }
    const replayPlan = planMutationScenarios(
      inventory,
      campaign.baseline,
      campaign.selected.flatMap((id) => {
        const candidate = candidates.get(id);
        return candidate ? [candidate] : [];
      }),
      scenarioOwners,
    );
    if (
      !equalSet(campaign.universe, [...candidates.keys()]) ||
      !equalSet(
        campaign.results.map((result) => result.id),
        campaign.selected,
      ) ||
      !equalSet(
        campaign.notRun,
        [...candidates.keys()].filter((id) => !selected.has(id)),
      ) ||
      campaign.selected.some((id) => !candidates.has(id))
    ) {
      campaignValid = false;
    }
    for (const result of campaign.results) {
      const candidate = candidates.get(result.id);
      if (!candidate || (!result.execution && result.status !== "inconclusive")) {
        campaignValid = false;
        continue;
      }
      if (result.execution) {
        const actual = classifyMutation(
          candidate,
          campaign.baseline,
          result.execution,
          replayPlan.get(result.id),
        );
        if (
          actual.status !== result.status ||
          !equalSet(actual.killingScenarios, result.killingScenarios)
        ) {
          campaignValid = false;
        }
      }
    }
  }

  if (campaign && !campaignValid) {
    errors.push(
      "Mutation campaign did not have matching provenance and clean baseline/confirmation",
    );
  }

  const detections = new Map(
    campaignValid && errors.length === 0
      ? campaign!.results
          .filter((result) => result.status === "killed")
          .map((result) => [result.id, result.killingScenarios])
      : [],
  );
  const exactJsonMutationIds = new Set<string>();
  if (
    campaignValid &&
    campaign?.confirmation &&
    errors.length === 0 &&
    (campaign.baseline.exactJsonPairs?.length || campaign.confirmation.exactJsonPairs?.length)
  ) {
    try {
      const wireCandidates = [...candidates.values()].filter((item) => item.kind === "wire");
      const provedBy = (trial: SuiteResult) =>
        exactJsonDetections(
          wireCandidates,
          (trial.exactJsonPairs ?? []).map((pair) => exactJsonPairSchema.parse(pair)),
          trial.runId,
          new Set(
            trial.outcomes.filter(({ status }) => status === "passed").map(({ name }) => name),
          ),
        );
      const baseline = provedBy(campaign.baseline);
      const confirmation = provedBy(campaign.confirmation);
      for (const [id, owners] of baseline) {
        const confirmed = confirmation.get(id);
        const repeated = [...owners].filter((name) => confirmed?.has(name));
        if (repeated.length) {
          detections.set(id, [...new Set([...(detections.get(id) ?? []), ...repeated])]);
          exactJsonMutationIds.add(id);
        }
      }
    } catch (error) {
      errors.push(`Exact JSON mutation evidence is invalid: ${String(error)}`);
    }
  }
  const exactStatusMutationIds = new Set<string>();
  const exactHeaderMutationIds = new Set<string>();
  const exactCookieMutationIds = new Set<string>();
  if (
    campaignValid &&
    campaign?.confirmation &&
    errors.length === 0 &&
    [campaign.baseline, campaign.confirmation].some(
      ({ exactStatusPairs, exactHeaderPairs, exactCookiePairs }) =>
        exactStatusPairs?.length || exactHeaderPairs?.length || exactCookiePairs?.length,
    )
  ) {
    try {
      // The mutation campaign uses two upstream fixtures even for a local parity run.
      const proved = confirmedExactTransportDetections(
        [...candidates.values()].filter((item) => item.kind === "wire"),
        campaign.baseline,
        campaign.confirmation,
        mode === "parity" ? suite : managedTransportSuite,
      );
      for (const [proofs, ids] of [
        [proved.status, exactStatusMutationIds],
        [proved.headers, exactHeaderMutationIds],
        [proved.cookies, exactCookieMutationIds],
      ] as const) {
        for (const [id, owners] of proofs) {
          detections.set(id, [...new Set([...(detections.get(id) ?? []), ...owners])]);
          ids.add(id);
        }
      }
    } catch {
      // Schema failures can contain incoming data. Publish only the evidence failure.
      errors.push("Exact transport mutation evidence is invalid");
    }
  }
  return {
    suite,
    suiteValid,
    hits,
    candidates,
    pendingCookieMutations,
    detections,
    exactJsonMutationIds,
    exactStatusMutationIds,
    exactHeaderMutationIds,
    exactCookieMutationIds,
    campaignValid,
    errors,
  };
}

function exactPristineScope(left: SuiteResult, right: SuiteResult) {
  const identities = (suite: SuiteResult) =>
    suite.outcomes
      .map(({ name, file, pinnedTests }) => [name, file, pinnedTests])
      .sort(([left], [right]) => String(left).localeCompare(String(right)));
  return (
    cleanSuite(left) &&
    cleanSuite(right) &&
    left.outcomes.every(({ file }) => !!file) &&
    JSON.stringify(left.paths) === JSON.stringify(right.paths) &&
    JSON.stringify(identities(left)) === JSON.stringify(identities(right))
  );
}

function validReferenceCoverage(
  suite: SuiteResult,
  inventory: Inventory,
  sources: ReadonlyMap<string, Source>,
  surfaces: ReadonlyMap<string, Surface>,
) {
  return suite.outcomes.every(({ name, coverage }) =>
    [coverage.TS, coverage.Rust].every(
      (value) =>
        value &&
        value.runId === suite.runId &&
        value.inventoryDigest === inventory.digest &&
        value.version === inventory.version &&
        value.scenario === name &&
        value.mutation === null &&
        value.mutationHits === 0 &&
        !value.mutationCountersOnly &&
        value.loaded.length > 0 &&
        value.loaded.every((id) => sources.has(id)) &&
        Object.keys(value.hits).every((id) => surfaces.has(id)),
    ),
  );
}

function validateSharedReference(
  inventory: Inventory,
  sources: ReadonlyMap<string, Source>,
  surfaces: ReadonlyMap<string, Surface>,
  sourceCandidates: ReadonlyMap<string, Mutation>,
  {
    suite,
    mode,
    candidateBuiltByRun,
    candidateBackend,
    referenceScope,
    campaign: localCampaign,
  }: EvidenceRun,
  { scope, controls, campaign, receiptDigest }: SharedReference,
) {
  const fingerprint = referenceScopeDigest(scope);
  const { baseline, confirmation } = campaign;
  if (
    mode !== "parity" ||
    !candidateBuiltByRun ||
    !candidateBackend ||
    localCampaign ||
    !referenceScope ||
    referenceScopeDigest(referenceScope) !== fingerprint ||
    scope.harnessDigest !== suite.harnessDigest ||
    scope.inventoryDigest !== inventory.digest ||
    campaign.runId === suite.runId ||
    !confirmation ||
    [suite, baseline, confirmation].some(
      (phase) =>
        phase.referenceScopeDigest !== fingerprint ||
        phase.inventoryDigest !== inventory.digest ||
        phase.harnessDigest !== scope.harnessDigest,
    ) ||
    !exactPristineScope(suite, baseline) ||
    suite.outcomes.some(({ coverage }) => coverage.TS?.mutationHits !== 0) ||
    !exactPristineScope(baseline, confirmation) ||
    !validReferenceCoverage(baseline, inventory, sources, surfaces) ||
    !validReferenceCoverage(confirmation, inventory, sources, surfaces) ||
    campaign.results.some(
      ({ execution }) => execution && execution.referenceScopeDigest !== fingerprint,
    )
  ) {
    return undefined;
  }
  const validated = validateRun(
    inventory,
    sources,
    surfaces,
    sourceCandidates,
    { suite: baseline, campaign, controls, mode: "reference-only" },
    suite,
  );
  return validated.campaignValid && !validated.errors.length
    ? { ...validated, receiptDigest, runId: campaign.runId }
    : undefined;
}

/** This is a gap report, not a weighted score that can hide missing evidence. */
export function assuranceReport(
  inventory: Inventory,
  rawPolicy: unknown,
  suite: SuiteResult,
  campaign: Campaign | undefined,
  mode: EvidenceRun["mode"],
  evidence: {
    controls?: EvidenceRun["controls"];
    routeGaps?: z.infer<typeof missingRoutesSchema>;
    candidateBuiltByRun?: boolean;
  } = {},
) {
  return assuranceReportForRuns(
    inventory,
    rawPolicy,
    [{ suite, campaign, mode, ...evidence }],
    evidence.routeGaps,
  );
}

export function assuranceReportForRuns(
  inventory: Inventory,
  rawPolicy: unknown,
  runs: [EvidenceRun, ...EvidenceRun[]],
  routeGaps: z.infer<typeof missingRoutesSchema> = {},
  sharedReference?: SharedReference,
) {
  const { suite, mode, controls } = runs[0];
  const policy = policySchema.parse(rawPolicy);
  const errors: string[] = [];
  const sources = new Map(inventory.sources.map((source) => [source.id, source]));
  const surfaces = new Map(inventory.surfaces.map((surface) => [surface.id, surface]));
  const sourceCandidates = new Map<string, Mutation>(
    inventory.mutations.map((mutation) => [mutation.id, { ...mutation, kind: "source" }]),
  );
  const candidates = new Map(sourceCandidates);
  const pendingCookieMutations = new Map<string, PendingWireCookie>();
  const hits = new Set<string>();
  const detections = new Map<string, Set<string>>();
  const exactJsonMutationIds = new Set<string>();
  const exactStatusMutationIds = new Set<string>();
  const exactHeaderMutationIds = new Set<string>();
  const exactCookieMutationIds = new Set<string>();
  const registered = new Set<string>();
  const passed = new Set<string>();
  const pinnedTests = new Map<string, Set<string>>();
  const sdkExports = new Map<string, Set<string>>();
  const aliases = exportAliasEdges(inventory);
  const runIds = new Set<string>();
  let hasValidCampaign = false;
  let reference: { runId: string; receiptDigest: string } | undefined;

  for (const run of runs) {
    const runId = run.suite.runId;
    if (runIds.has(runId)) {
      errors.push(`Duplicate assurance run: ${runId}`);
      continue;
    }
    runIds.add(runId);

    if (run.mode !== mode || run.suite.harnessDigest !== suite.harnessDigest) {
      errors.push(`Assurance run ${runId} has a different mode or harness fingerprint`);
      continue;
    }

    const validated = validateRun(inventory, sources, surfaces, sourceCandidates, run);
    const record = (error: string) => errors.push(runs.length === 1 ? error : `${runId}: ${error}`);
    if (mode === "reference-only") {
      record("Two upstream fixtures validate the harness; they do not establish Rust parity");
    } else if (!run.candidateBuiltByRun) {
      record("The assurance run did not build the Rust fixture from the recorded inputs");
    }
    validated.errors.forEach(record);
    for (const [id, candidate] of validated.candidates) candidates.set(id, candidate);
    for (const [id, pending] of validated.pendingCookieMutations)
      pendingCookieMutations.set(id, pending);
    for (const name of validated.suite.registered) registered.add(name);
    if (!validated.suiteValid) continue;

    hasValidCampaign ||= !!validated.campaignValid;
    for (const id of validated.exactJsonMutationIds) exactJsonMutationIds.add(id);
    for (const id of validated.exactStatusMutationIds) exactStatusMutationIds.add(id);
    for (const id of validated.exactHeaderMutationIds) exactHeaderMutationIds.add(id);
    for (const id of validated.exactCookieMutationIds) exactCookieMutationIds.add(id);
    for (const id of validated.hits) hits.add(id);
    for (const outcome of validated.suite.outcomes) {
      if (outcome.status !== "passed") continue;
      passed.add(outcome.name);
      if (
        run.mode === "parity" &&
        run.candidateBuiltByRun &&
        (outcome.sdkExport || outcome.name === createAuthClientWitness.scenario)
      ) {
        if (validSdkExport(inventory, validated.suite, outcome, sources, surfaces, aliases)) {
          const id = outcome.sdkExport!.id;
          const owners = sdkExports.get(id) ?? new Set<string>();
          owners.add(outcome.name);
          sdkExports.set(id, owners);
        } else {
          record(`${outcome.name}: invalid SDK export witness`);
        }
      }
      const proofs = outcome.pinnedTests;
      if (outcome.adapterCallbacks && run.mode === "parity" && run.candidateBuiltByRun) {
        const matched = adapterCallbackCases.filter(({ bindingHash }) => bindingHash);
        if (
          outcome.name !== adapterCallbackScenario ||
          outcome.file !== adapterCallbackScenarioFile ||
          outcome.adapterCallbacks.TS !== adapterCallbackReceipt ||
          outcome.adapterCallbacks.Rust !== adapterCallbackReceipt ||
          !matched.every(
            ({ id, source, sourceSha256, snippetHash }) =>
              sources.get(source)?.sha256 === sourceSha256 &&
              surfaces.get(id)?.kind === "upstream-test" &&
              surfaces.get(id)?.source === source &&
              surfaces.get(id)?.snippetHash === snippetHash,
          )
        ) {
          record(`${outcome.name}: invalid paired adapter callback receipt`);
        } else {
          for (const { id } of matched) pinnedTests.set(id, new Set([outcome.name]));
        }
      }
      if (!proofs || run.mode === "reference-only" || !run.candidateBuiltByRun) continue;
      const unique = new Set(proofs.map(({ id }) => id));
      const valid =
        unique.size === proofs.length &&
        proofs.every((proof) => {
          const surface = surfaces.get(proof.id);
          const source = surface && sources.get(surface.source);
          const matchingRows = surface?.dynamic
            ? surface.literalRows !== undefined && proof.rows === surface.literalRows
            : proof.rows === undefined;
          return (
            surface?.kind === "upstream-test" &&
            matchingRows &&
            source?.origin === "repository" &&
            source.sha256 === proof.sourceSha256 &&
            surface.snippetHash === proof.snippetSha256
          );
        });
      if (!valid) {
        record(`${outcome.name}: invalid pinned upstream test identity`);
        continue;
      }
      for (const { id } of proofs) {
        const scenarios = pinnedTests.get(id) ?? new Set<string>();
        scenarios.add(outcome.name);
        pinnedTests.set(id, scenarios);
      }
    }
    for (const [id, names] of validated.detections) {
      const owners = detections.get(id) ?? new Set();
      for (const name of names) owners.add(name);
      detections.set(id, owners);
    }
  }

  if (sharedReference) {
    const shared =
      errors.length === 0 && !runIds.has(sharedReference.campaign.runId)
        ? validateSharedReference(
            inventory,
            sources,
            surfaces,
            sourceCandidates,
            runs[0],
            sharedReference,
          )
        : undefined;
    if (!shared) {
      errors.push("Shared reference campaign did not match a clean managed parity scope");
    } else {
      hasValidCampaign = true;
      reference = { runId: shared.runId, receiptDigest: shared.receiptDigest };
      for (const [id, candidate] of shared.candidates) candidates.set(id, candidate);
      for (const [id, pending] of shared.pendingCookieMutations)
        pendingCookieMutations.set(id, pending);
      for (const id of shared.exactJsonMutationIds) exactJsonMutationIds.add(id);
      for (const id of shared.exactStatusMutationIds) exactStatusMutationIds.add(id);
      for (const id of shared.exactHeaderMutationIds) exactHeaderMutationIds.add(id);
      for (const id of shared.exactCookieMutationIds) exactCookieMutationIds.add(id);
      for (const [id, names] of shared.detections) {
        const owners = detections.get(id) ?? new Set();
        for (const name of names) owners.add(name);
        detections.set(id, owners);
      }
    }
  }

  const excluded = new Set(policy.excludedPackages.map((item) => item.package));
  const explicitlyExcluded = new Set(policy.excludedSurfaces.map((item) => item.id));

  for (const id of explicitlyExcluded) {
    if (!surfaces.has(id)) {
      errors.push(`Unknown excluded surface: ${id}`);
    }
  }

  const excludedSurfaces = inventory.surfaces.filter(
    (surface) =>
      excluded.has(sources.get(surface.source)!.package) || explicitlyExcluded.has(surface.id),
  );
  const excludedIds = new Set(excludedSurfaces.map((surface) => surface.id));
  const included = inventory.surfaces.filter((surface) => !excludedIds.has(surface.id));
  const equivalent = new Set(policy.equivalentMutations.map((item) => item.id));

  for (const id of equivalent) {
    if (!candidates.has(id)) {
      errors.push(`Unknown equivalent mutation: ${id}`);
    }
  }

  const selectorKey = ({ source, kind, name }: Pick<Surface, "source" | "kind" | "name">) =>
    JSON.stringify([source, kind, name]);
  const surfacesByKey = Map.groupBy(inventory.surfaces, selectorKey);
  const mapped = new Set<string>();
  const owners = new Map<string, string>();
  const contracts = policy.contracts.map((contract) => {
    const gaps: string[] = [];
    const anchors: string[] = [];

    if (owners.has(contract.id)) {
      errors.push(`Duplicate contract identity: ${contract.id}`);
    }

    owners.set(contract.id, contract.claim);

    for (const selector of contract.upstream) {
      const matches = "id" in selector ? undefined : surfacesByKey.get(selectorKey(selector));
      const surface =
        "id" in selector
          ? surfaces.get(selector.id)
          : matches?.length === 1
            ? matches[0]
            : undefined;

      if (!surface) {
        gaps.push(
          `Upstream selector resolves to ${matches?.length ?? 0} records: ${JSON.stringify(selector)}`,
        );
        continue;
      }

      const { id } = surface;

      if (excludedIds.has(id)) {
        gaps.push(`Contract refers to excluded surface: ${id}`);
      }

      mapped.add(id);
      anchors.push(id);
    }

    for (const name of contract.scenarios) {
      if (!passed.has(name)) {
        gaps.push(`Missing successful scenario: ${name}`);
      }
    }

    for (const id of contract.mutations) {
      if (!candidates.has(id)) {
        gaps.push(`Unknown required mutation: ${id}`);
      } else if (!contract.scenarios.some((name) => detections.get(id)?.has(name))) {
        gaps.push(`Required mutation has no detection by its contract owner: ${id}`);
      }
    }

    return {
      ...contract,
      anchors,
      status: gaps.length ? "unproven" : "proven",
      gaps,
    };
  });
  const sdkExportMappings = [...sdkExports]
    .filter(([id]) => !excludedIds.has(id))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([id, scenarios]) => {
      mapped.add(id);
      return { id, scenarios: [...scenarios].sort() };
    });
  const pendingAliases = [...mapped].filter((id) => !excludedIds.has(id));
  const derivedExportMappings: { id: string; from: string }[] = [];
  for (const from of pendingAliases) {
    for (const id of aliases.get(from) ?? []) {
      if (mapped.has(id) || excludedIds.has(id)) continue;
      mapped.add(id);
      pendingAliases.push(id);
      derivedExportMappings.push({ id, from });
    }
  }
  derivedExportMappings.sort((left, right) => left.id.localeCompare(right.id));
  const derivedOptionMappings: { id: string; from: string }[] = [];
  for (const [left, right] of matchingOptionDeclarations(inventory)) {
    if (excludedIds.has(left) || excludedIds.has(right) || mapped.has(left) === mapped.has(right))
      continue;
    const [id, from] = mapped.has(left) ? [right, left] : [left, right];
    mapped.add(id);
    derivedOptionMappings.push({ id, from });
  }
  derivedOptionMappings.sort((left, right) => left.id.localeCompare(right.id));
  const pinnedTestMappings = [...pinnedTests]
    .filter(([id]) => !excludedIds.has(id))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([id, scenarios]) => {
      mapped.add(id);
      return { id, scenarios: [...scenarios].sort() };
    });
  const testsBySource = Map.groupBy(
    inventory.surfaces.filter((surface) => surface.kind === "upstream-test"),
    (surface) => surface.source,
  );
  const derivedTestFileMappings: { id: string; tests: string[] }[] = [];
  for (const file of included) {
    if (file.kind !== "test-file" || mapped.has(file.id)) continue;
    const tests = testsBySource.get(file.source)?.map((test) => test.id);
    if (tests?.length && tests.every((id) => mapped.has(id) && !excludedIds.has(id))) {
      mapped.add(file.id);
      derivedTestFileMappings.push({ id: file.id, tests });
    }
  }
  const summarize = (kind: Surface["kind"]) => {
    const all = included.filter((surface) => surface.kind === kind);
    return {
      total: all.length,
      reached: all.filter((surface) => hits.has(surface.id)).length,
      missing: all.filter((surface) => !hits.has(surface.id)).map((surface) => surface.id),
    };
  };
  const measuredControlFlow = included.flatMap(({ id, controlProbe }) => {
    if (!controlProbe) return [];
    const arms = controlFlowArms(id, controlProbe);
    return arms.every((arm) => surfaces.has(arm) && !excludedIds.has(arm)) ? [{ id, arms }] : [];
  });
  const measuredControlFlowIds = new Set(measuredControlFlow.map(({ id }) => id));
  const semantic = included.filter(
    (surface) =>
      !["branch", "function"].includes(surface.kind) && !measuredControlFlowIds.has(surface.id),
  );
  const unmapped = semantic
    .filter((surface) => !mapped.has(surface.id))
    .map((surface) => surface.id);
  const branches = summarize("branch");
  const functions = summarize("function");
  const unresolvedMutations = [...candidates]
    .filter(
      ([id, candidate]) =>
        !equivalent.has(id) &&
        !detections.has(id) &&
        !(
          candidate.kind === "source" && excluded.has(sources.get(candidate.source)?.package ?? "")
        ),
    )
    .map(([id]) => id);
  unresolvedMutations.push(...pendingCookieMutations.keys());
  const pending = new Set([...unmapped, ...branches.missing, ...functions.missing]);
  const missingRoutes = Object.entries(routeGaps).flatMap(([plugin, routes]) =>
    routes.map((route) => ({ plugin, route })),
  );
  const packages = Object.fromEntries(
    [...Map.groupBy(included, (surface) => sources.get(surface.source)!.package)]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, entries]) => {
        const kinds = [...Map.groupBy(entries, (entry) => entry.kind)].map(([kind, records]) => [
          kind,
          {
            total: records.length,
            pending: records.filter((record) => pending.has(record.id)).length,
          },
        ]);
        return [name, Object.fromEntries(kinds)];
      }),
  );
  const complete =
    hasValidCampaign &&
    errors.length === 0 &&
    missingRoutes.length === 0 &&
    unmapped.length === 0 &&
    !branches.missing.length &&
    !functions.missing.length &&
    contracts.every((contract) => contract.status === "proven") &&
    unresolvedMutations.length === 0;
  return {
    schemaVersion: 1,
    runId: suite.runId,
    runIds: [...runIds],
    ...(reference && { reference }),
    version: inventory.version,
    commit: inventory.commit,
    inventoryDigest: inventory.digest,
    policyDigest: digest(JSON.stringify(policy)),
    mode,
    controls,
    status: complete ? "complete-within-declared-scope" : "incomplete",
    errors,
    summary: {
      scenarios: registered.size,
      passed: passed.size,
      upstreamSurfaces: inventory.surfaces.length,
      excludedSurfaces: excludedSurfaces.length,
      missingRoutes: missingRoutes.length,
      unmapped: unmapped.length,
      branchArms: branches.total,
      reachedBranchArms: branches.reached,
      functions: functions.total,
      reachedFunctions: functions.reached,
      contracts: contracts.length,
      provenContracts: contracts.filter((contract) => contract.status === "proven").length,
      mutationDetections: detections.size,
      exactJsonMutationDetections: exactJsonMutationIds.size,
      exactStatusMutationDetections: exactStatusMutationIds.size,
      exactHeaderMutationDetections: exactHeaderMutationIds.size,
      exactCookieMutationDetections: exactCookieMutationIds.size,
      unresolvedMutations: unresolvedMutations.length,
      pendingCookieMutations: pendingCookieMutations.size,
    },
    contracts,
    sdkExportMappings,
    derivedExportMappings,
    derivedOptionMappings,
    pinnedTestMappings,
    derivedTestFileMappings,
    measuredControlFlow,
    packages,
    branches,
    functions,
    missingRoutes,
    unmapped,
    unresolvedMutations,
    pendingCookieMutations: [...pendingCookieMutations].map(([id, target]) => ({ id, ...target })),
    exclusions: {
      packages: policy.excludedPackages,
      surfaces: policy.excludedSurfaces,
      equivalentMutations: policy.equivalentMutations,
      affectedSurfaces: excludedSurfaces.map((surface) => surface.id),
    },
  };
}
