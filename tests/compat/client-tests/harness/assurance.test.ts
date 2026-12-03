import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

import { createInstrumenter } from "istanbul-lib-instrument";
import { expect, test, vi } from "vitest";

import { serveFixture } from "../../reference-server/http.ts";
import { command, digest, upstreamPin, writeJSON } from "../support/assurance/common";
import { controlFlowArms, instrumentControlFlow } from "../support/assurance/control-flow";
import { CoverageScope } from "../support/assurance/coverage-scope";
import {
  coverageSchema,
  mergeScenarioCoverage,
  setAssurancePhase,
  type ScenarioCoverage,
} from "../support/assurance/evidence";
import { generateCase, generatedCaseSchema, reduceActions } from "../support/assurance/generated";
import {
  exportAliasEdges,
  type Inventory,
  matchingOptionDeclarations,
  publishedEntrypoints,
  runtimeEvidence,
  type Source,
  sourceSurfaces,
} from "../support/assurance/inventory";
import {
  type Campaign,
  classifyMutation,
  cleanSuite,
  focusedReplayPaths,
  type Mutation,
  planMutationScenarios,
} from "../support/assurance/mutations";
import {
  mergeBaselineShards,
  readSuiteReceipt,
  type SuiteResult,
} from "../support/assurance/processes";
import { referenceScopeDigest, type ReferenceScope } from "../support/assurance/reference-scope";
import { assuranceReport, assuranceReportForRuns } from "../support/assurance/report";
import { createAuthClientWitness } from "../support/assurance/sdk-export";
import { replayPinnedTests } from "../support/assurance/upstream-tests";
import { mutateTransport, wireMutationId, wireMutationSchema } from "../support/assurance/wire";

test("a grouped replay keeps the first failure and the remaining diagnostics", async () => {
  const assertion = async () => expect("changed value").toBe("original value");
  const setup = async () => {
    throw new Error("Fixture setup failed");
  };
  await expect(
    replayPinnedTests(
      [
        { name: "first assertion", run: assertion },
        { name: "later setup", run: setup },
      ],
      { expect },
    ),
  ).rejects.toMatchObject({
    cause: { name: "AssertionError" },
    errors: [{ message: "first assertion" }, { message: "later setup" }],
  });
  await expect(
    replayPinnedTests(
      [
        { name: "first setup", run: setup },
        { name: "later assertion", run: assertion },
      ],
      { expect },
    ),
  ).rejects.toMatchObject({
    cause: { name: "Error", message: "Fixture setup failed" },
    errors: [{ message: "first setup" }, { message: "later assertion" }],
  });
});

test("upstream inventory discovers undeclared options, test templates and unmeasured decisions", () => {
  const text = `import { test as check, describe } from "vitest";
    export type UnseenOptions = { enabled?: boolean; nested: { quota: number }; callback: (ctx: {notAnOption: string}) => void };
    const authTest = check.extend({});
    describe("fresh upstream behavior", () => { authTest.each([1, 2])("boundary %s", () => {}); check.todo("not ported"); });
    const fixture = { test: { createUser() {} } }; fixture.test.createUser();`;
  const source: Source = {
    id: "upstream-example",
    package: "example",
    origin: "repository",
    path: "unseen.test.ts",
    sha256: digest(text),
  };
  const inventory = sourceSurfaces(source, text);
  expect(inventory.filter((item) => item.kind === "option").map((item) => item.name)).toEqual([
    "UnseenOptions.enabled",
    "UnseenOptions.nested",
    "UnseenOptions.nested.quota",
    "UnseenOptions.callback",
  ]);
  expect(
    inventory.filter((item) => item.kind === "upstream-test").map((item) => item.name),
  ).toEqual(["fresh upstream behavior > boundary %s", "fresh upstream behavior > not ported"]);

  const runtime = runtimeEvidence(
    { ...source, path: "unloaded.mjs" },
    "export function decision(x) { if (x) return x?.field; return null; }",
  );
  expect(
    runtime.surfaces.filter(
      (surface) => surface.kind === "branch" && surface.id.includes("#branch:"),
    ),
  ).toHaveLength(2);
  expect(runtime.surfaces.filter((surface) => surface.controlProbe)).toHaveLength(1);
  expect(runtime.surfaces.some((surface) => surface.kind === "unmeasured-control-flow")).toBe(true);
});

test("named re-exports share their binding across uniquely resolved upstream modules", () => {
  const contents = [
    ["src/implementation.ts", "export function write() { return 1; }"],
    ["src/ambiguous.ts", "export function write() { return 2; }"],
    ["src/ambiguous.tsx", "export function write() { return 3; }"],
    [
      "src/barrel.ts",
      `export { write as publish } from "./implementation.js";
       export { write as uncertain } from "./ambiguous.js";
       export { write as foreign } from "../sibling.js";
       export * from "./implementation.js";`,
    ],
    [
      "src/index.ts",
      `import { publish as binding } from "./barrel.js";
       export { binding as store };`,
    ],
  ] as const;
  const sources: Source[] = contents.map(([path, text]) => ({
    id: `git:${path}`,
    package: "example",
    path,
    origin: "repository",
    sha256: digest(text),
  }));
  const sibling: Source = {
    ...sources[0]!,
    id: "git:sibling.js",
    package: "other",
    path: "sibling.js",
  };
  const surfaces = contents.flatMap(([, text], index) => sourceSurfaces(sources[index]!, text));
  surfaces.push(...sourceSurfaces(sibling, "export function write() { return 4; }"));
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [...sources, sibling],
    surfaces,
    mutations: [],
  };
  const get = (name: string) => surfaces.find((entry) => entry.name === name)!.id;
  const aliases = exportAliasEdges(inventory);
  expect(aliases.get(get("publish"))).toEqual(new Set([get("write"), get("store")]));
  expect(aliases.get(get("uncertain"))).toBeUndefined();
  expect(aliases.get(get("foreign"))).toBeUndefined();
  expect(aliases.get(get("* from ./implementation.js"))).toBeUndefined();
});

test("published aliases follow pinned entrypoints for runtime code and declarations", () => {
  const manifest: Source = {
    id: "npm:@example/implementation/package.json",
    package: "@example/implementation",
    path: "package.json",
    origin: "published",
    sha256: "manifest",
    entrypoints: publishedEntrypoints({
      ".": { types: "./dist/index.d.mts", import: "./dist/index.mjs", default: "./dist/index.mjs" },
      "./ambiguous": { browser: "./dist/browser.mjs", default: "./dist/index.mjs" },
      "./blocked": { browser: null, default: "./dist/index.mjs" },
    }),
  };
  const files = [
    [
      manifest.package,
      "index.mjs",
      `const local = 1; export { local as exposed, local as alsoExposed };`,
    ],
    [manifest.package, "index.d.mts", `export declare const exposed: number;`],
    [
      "example",
      "index.mjs",
      `export { exposed as alias } from "@example/implementation";
       export { exposed as ambiguous } from "@example/implementation/ambiguous";
       export { exposed as blocked } from "@example/implementation/blocked";`,
    ],
    ["example", "index.d.mts", `export { exposed as typedAlias } from "@example/implementation";`],
  ] as const;
  const entries = files.map(([pkg, file, text]) => {
    const source: Source = {
      id: `npm:${pkg}/dist/${file}`,
      package: pkg,
      path: `dist/${file}`,
      origin: "published",
      sha256: digest(text),
    };
    return { source, surfaces: sourceSurfaces(source, text) };
  });
  const edges = exportAliasEdges({
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [manifest, ...entries.map(({ source }) => source)],
    surfaces: entries.flatMap(({ surfaces }) => surfaces),
    mutations: [],
  });
  const [runtime, types, importer, typedImporter] = entries;
  expect(edges.get(importer!.surfaces[0]!.id)).toEqual(new Set([runtime!.surfaces[0]!.id]));
  expect(edges.get(runtime!.surfaces[1]!.id)).toEqual(new Set([runtime!.surfaces[0]!.id]));
  expect(edges.get(typedImporter!.surfaces[0]!.id)).toEqual(new Set([types!.surfaces[0]!.id]));
  expect(edges.has(importer!.surfaces[1]!.id)).toBe(false);
  expect(edges.has(importer!.surfaces[2]!.id)).toBe(false);
});

test("only unchanged emitted option declarations in the matching module share an anchor", () => {
  const contents = [
    [
      "repository",
      "packages/example/src/options.ts",
      "export type WidgetOptions = { /** Limit */ limit?: number; path: string; tag: 'x' };",
    ],
    [
      "published",
      "dist/options.d.mts",
      'export type WidgetOptions = { limit?: number; path?: string; tag: "x" };',
    ],
    [
      "published",
      "dist/other.d.mts",
      "export type WidgetOptions = { limit?: number; path: string };",
    ],
  ] as const;
  const sources: Source[] = contents.map(([origin, path, text]) => ({
    id: `${origin}:${path}`,
    package: "example",
    path,
    origin,
    sha256: digest(text),
  }));
  const surfaces = contents.flatMap(([, , text], index) => sourceSurfaces(sources[index]!, text));
  const pairs = matchingOptionDeclarations({
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources,
    surfaces,
    mutations: [],
  });
  expect(
    pairs.map(([left, right]) => [
      surfaces.find(({ id }) => id === left)!.name,
      surfaces.find(({ id }) => id === right)!.name,
    ]),
  ).toEqual([
    ["WidgetOptions.limit", "WidgetOptions.limit"],
    ["WidgetOptions.tag", "WidgetOptions.tag"],
  ]);
});

test("optional chains contribute one decision per optional operator", () => {
  const text = `
    const read = (input) => input?.owner.read();
    const nested = (input) => input?.owner?.read?.();
    const call = (input) => input?.().result;
  `;
  const source: Source = {
    id: "npm:probe/dist/index.mjs",
    package: "probe",
    path: "dist/index.mjs",
    origin: "published",
    sha256: digest(text),
  };
  const { surfaces } = runtimeEvidence(source, text);
  const decisions = surfaces
    .filter(({ kind }) => kind === "unmeasured-control-flow")
    .map(({ start, end }) => text.slice(start, end));
  expect(decisions.sort()).toEqual([
    "input?.()",
    "input?.owner",
    "input?.owner",
    "input?.owner?.read",
    "input?.owner?.read?.()",
  ]);
});

test("control-flow probes preserve short circuits, receivers, loop bodies and catch behavior", () => {
  const text = `
    let evaluated = 0;
    const owner = { value: 3, read() { return this.value; } };
    const read = (input) => input?.value;
    const load = () => { evaluated++; return owner; };
    const called = () => 4;
    let total = 0;
    for (const n of [1, 2]) total += n;
    while (total > 1) total--;
    try { throw new Error("fixture"); } catch { total++; }
    let diagnostic;
    const received = { invalid: 0 };
    try { received?.invalid(); } catch (error) { diagnostic = error.message; }
    globalThis.result = [read(owner), read(null), load()?.value, owner?.read(), owner.read?.(), called?.(), evaluated, total, diagnostic];
  `;
  const source: Source = {
    id: "npm:probe/dist/index.mjs",
    package: "probe",
    path: "dist/index.mjs",
    origin: "published",
    sha256: digest(text),
  };
  const { surfaces } = runtimeEvidence(source, text);
  const probes = surfaces.flatMap(({ id, controlProbe }) =>
    controlProbe ? [{ id, probe: controlProbe }] : [],
  );
  const counts = new Map<string, number>();
  const hit = (id: string) => counts.set(id, (counts.get(id) ?? 0) + 1);
  const context = {
    result: null,
    __compatEnterControlFlow: hit,
    __compatObserveNullable(entered: string, shortCircuited: string, value: unknown) {
      hit(value === null || value === undefined ? shortCircuited : entered);
      return value;
    },
    __compatObserveCondition(truthy: string, falsy: string, value: unknown) {
      hit(value ? truthy : falsy);
      return value;
    },
  };
  runInNewContext(instrumentControlFlow(text, probes), context);
  expect(context.result).toEqual([
    3,
    undefined,
    3,
    3,
    3,
    4,
    1,
    2,
    "received?.invalid is not a function",
  ]);
  const read = probes.find(({ probe }) => text.slice(probe.start, probe.end) === "input")!;
  expect(controlFlowArms(read.id, read.probe).map((id) => counts.get(id))).toEqual([1, 1]);
  const loops = surfaces.filter((entry) => entry.name === "ForOfStatement entered");
  expect(loops.map(({ id }) => counts.get(id))).toEqual([2]);
  const whileLoop = probes.find(({ probe }) => probe.kind === "condition")!;
  expect(controlFlowArms(whileLoop.id, whileLoop.probe).map((id) => counts.get(id))).toEqual([
    2, 1,
  ]);
  const handlers = surfaces.filter((entry) => entry.name === "CatchClause entered");
  expect(handlers.map(({ id }) => counts.get(id))).toEqual([1, 1]);
});

test("lexical optional probes preserve evaluation, references, and Istanbul anchors", () => {
  const text = `
    "use strict";
    const effects = [];
    const argument = () => { effects.push("argument"); return 2; };
    const receiver = {
      value: 5,
      get read() {
        effects.push("getter");
        return function (number) { return this.value + number; };
      },
    };
    const slot = {
      get owner() { effects.push("dynamic"); return receiver; },
    };
    const read = (owner) => owner?.read(argument());
    const call = (callback) => callback?.(argument());
    const chain = (owner) => owner?.child?.read(argument());
    const grouped = (owner) => (owner?.read)(argument());
    const groupedChain = (owner) => (owner?.child).read?.(argument());
    const dynamic = (options) => options.owner?.read(argument());
    const foreign = () => external?.(argument());
    const catchMessage = (attempt) => {
      try { return attempt(); } catch (error) { return error.message; }
    };
    let pending = { ready: () => false };
    while (pending?.ready()) pending = null;
    for (const owner of [receiver]) owner?.read(argument())
    globalThis.result = [
      read(null), read(receiver), call(null), call((n) => n + 4),
      chain(null), chain({ child: null }), chain({ child: receiver }),
      grouped(receiver), groupedChain({ child: receiver }), dynamic(slot), foreign(),
      catchMessage(() => groupedChain(null)), catchMessage(() => read({ read: 0 })),
      catchMessage(() => { const result = later?.(); const later = null; return result; }),
      effects,
    ];
  `;
  const source: Source = {
    id: "npm:probe/dist/lexical.mjs",
    package: "probe",
    path: "dist/lexical.mjs",
    origin: "published",
    sha256: digest(text),
  };
  const { surfaces } = runtimeEvidence(source, text);
  const decisions = surfaces.filter((entry) => entry.kind === "unmeasured-control-flow");
  const optional = (expression: string) =>
    decisions.filter(({ start, end }) => text.slice(start, end) === expression);
  for (const expression of [
    "owner?.read",
    "callback?.(argument())",
    "owner?.child",
    "pending?.ready",
    "later?.()",
  ]) {
    expect(
      optional(expression).some(({ controlProbe }) => controlProbe?.kind === "local-nullable"),
    ).toBe(true);
  }
  for (const expression of [
    "options.owner?.read",
    "owner?.child?.read",
    "(owner?.child).read?.(argument())",
    "external?.(argument())",
  ]) {
    expect(optional(expression)).toHaveLength(1);
    expect(optional(expression)[0]?.controlProbe).toBeUndefined();
  }
  const groupedMember = optional("owner?.read").find(
    ({ start }) => start !== undefined && text[start - 1] === "(",
  );
  expect(groupedMember).toBeDefined();
  expect(groupedMember?.controlProbe).toBeUndefined();

  const probes = surfaces.flatMap(({ id, controlProbe }) =>
    controlProbe ? [{ id, probe: controlProbe }] : [],
  );
  const instrumented = instrumentControlFlow(text, probes);
  const reference = { result: null, external: null };
  runInNewContext(text, reference);
  const counts = new Map<string, number>();
  const hit = (id: string) => counts.set(id, (counts.get(id) ?? 0) + 1);
  const trial = {
    result: null,
    external: null,
    __compatEnterControlFlow: hit,
    __compatObserveNullable(continued: string, short: string, value: unknown) {
      hit(value === null || value === undefined ? short : continued);
      return value;
    },
    __compatObserveCondition(continued: string, short: string, value: unknown) {
      hit(value ? continued : short);
      return value;
    },
  };
  runInNewContext(instrumented, trial);
  expect(trial.result).toEqual(reference.result);
  expect(trial.result).toEqual([
    undefined,
    7,
    undefined,
    6,
    undefined,
    undefined,
    7,
    7,
    7,
    7,
    undefined,
    "Cannot read properties of undefined (reading 'read')",
    "owner?.read is not a function",
    "Cannot access 'later' before initialization",
    [
      "getter",
      "argument",
      "getter",
      "argument",
      "argument",
      "getter",
      "argument",
      "getter",
      "argument",
      "getter",
      "argument",
      "dynamic",
      "getter",
      "argument",
      "argument",
    ],
  ]);
  const chainStart = optional("owner?.child").find(
    ({ end }) => end !== undefined && text.startsWith("?.read", end),
  )!;
  expect(counts.get(`${chainStart.id}#continued`)).toBe(2);
  expect(counts.get(`${chainStart.id}#short-circuited`)).toBe(1);

  const instrumenter = createInstrumenter({ esModules: true, compact: true });
  const anchors = (input: string) => {
    instrumenter.instrumentSync(input, source.id);
    const coverage = instrumenter.lastFileCoverage();
    return {
      branches: Object.entries(coverage.branchMap).map(([id, branch]) => [
        id,
        branch.type,
        branch.loc.start?.line,
        branch.locations.map((location) => location.start?.line),
      ]),
      functions: Object.entries(coverage.fnMap).map(([id, fn]) => [id, fn.name, fn.loc.start.line]),
    };
  };
  expect(anchors(instrumented)).toEqual(anchors(text));
});

function suite(): SuiteResult {
  return {
    runId: "run",
    inventoryDigest: "inventory",
    harnessDigest: "harness",
    paths: ["tests/owner.test.ts"],
    code: 0,
    timedOut: false,
    complete: true,
    registered: ["owner"],
    outcomes: [
      {
        name: "owner",
        status: "passed",
        coverage: {
          TS: {
            schemaVersion: 1,
            runId: "run",
            version: upstreamPin.version,
            inventoryDigest: "inventory",
            scenario: "owner",
            hits: { "loaded#branch:0:0": 1 },
            loaded: ["loaded"],
            mutation: null,
            mutationHits: 0,
          },
        },
      },
    ],
    wireCandidates: [],
    wireReceipts: [],
    errors: [],
  };
}

test("SDK export witnesses require the exact called binding and candidate-backed workflow", () => {
  const pilot = createAuthClientWitness;
  const entrypoint = {
    id: pilot.source,
    package: "better-auth",
    path: "dist/client/index.mjs",
    origin: "published" as const,
    sha256: digest("public entrypoint"),
  };
  const binding = {
    ...entrypoint,
    id: pilot.bindingSource,
    path: "dist/client/vanilla.mjs",
    sha256: digest("resolved binding"),
  };
  const unrelatedExport = "other export";
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [
      entrypoint,
      binding,
      {
        ...entrypoint,
        id: "npm:better-auth/package.json",
        path: "package.json",
        entrypoints: { "./client": { runtime: [entrypoint.path], types: [] } },
      },
    ],
    surfaces: [
      {
        id: pilot.id,
        source: entrypoint.id,
        kind: "export",
        name: "createAuthClient",
        line: 1,
        reexport: { specifier: "./vanilla.mjs", name: "createAuthClient" },
      },
      { id: pilot.binding, source: binding.id, kind: "export", name: "createAuthClient", line: 1 },
      {
        id: pilot.invocation,
        source: binding.id,
        kind: "function",
        name: "createAuthClient",
        line: 1,
      },
      { id: unrelatedExport, source: entrypoint.id, kind: "export", name: "other", line: 1 },
    ],
    mutations: [],
  };
  const policy = {
    schemaVersion: 1,
    upstreamVersion: upstreamPin.version,
    commit: upstreamPin.commit,
    excludedPackages: [],
    excludedSurfaces: [],
    equivalentMutations: [],
    contracts: [],
  };
  const execution = suite();
  execution.registered = [pilot.scenario];
  execution.paths = [pilot.file];
  const outcome = execution.outcomes[0]!;
  outcome.name = pilot.scenario;
  outcome.file = pilot.file;
  const coverage = {
    ...outcome.coverage.TS!,
    scenario: pilot.scenario,
    hits: { [pilot.invocation]: 1 },
    loaded: [entrypoint.id, binding.id],
  };
  outcome.coverage = { TS: structuredClone(coverage), Rust: structuredClone(coverage) };
  outcome.sdkExport = {
    id: pilot.id,
    sourceSha256: entrypoint.sha256,
    binding: pilot.binding,
    bindingSha256: binding.sha256,
    requests: pilot.requests.map(([method, path, status]) => [method, path, status]),
  };
  const report = (
    variant = execution,
    mode: "parity" | "reference-only" = "parity",
    candidateBuiltByRun = true,
  ) =>
    assuranceReport(inventory, policy, variant, undefined, mode, {
      controls: {
        runId: execution.runId,
        harnessDigest: execution.harnessDigest,
        code: 0,
        timedOut: false,
      },
      candidateBuiltByRun,
    });

  const proved = report();
  expect(proved.errors).toEqual([]);
  expect(proved.sdkExportMappings).toEqual([{ id: pilot.id, scenarios: [pilot.scenario] }]);
  expect(proved.derivedExportMappings).toEqual([{ id: pilot.binding, from: pilot.id }]);
  expect(proved.unmapped).toEqual([unrelatedExport]);

  expect(report(execution, "reference-only").sdkExportMappings).toEqual([]);
  expect(report(execution, "parity", false).sdkExportMappings).toEqual([]);
  const corruptions: Array<(variant: SuiteResult["outcomes"][number]) => void> = [
    (variant) => {
      variant.coverage.Rust!.hits[pilot.invocation] = 0;
    },
    (variant) => {
      variant.coverage.Rust!.runId = "stale";
    },
    (variant) => {
      variant.coverage.Rust = undefined;
    },
    (variant) => {
      variant.sdkExport!.sourceSha256 = digest("wrong source");
    },
    (variant) => {
      variant.sdkExport!.bindingSha256 = digest("wrong binding");
    },
    (variant) => {
      variant.sdkExport!.id = unrelatedExport;
    },
    (variant) => {
      variant.sdkExport!.binding = unrelatedExport;
    },
    (variant) => {
      variant.sdkExport!.requests.pop();
    },
  ];
  for (const corrupt of corruptions) {
    const variant = structuredClone(execution);
    corrupt(variant.outcomes[0]!);
    const rejected = report(variant);
    expect(rejected.errors).toContain(`${pilot.scenario}: invalid SDK export witness`);
    expect(rejected.sdkExportMappings).toEqual([]);
    expect(rejected.derivedExportMappings).toEqual([]);
  }
});

test("baseline shards preserve scenario evidence and reject duplicate or stale receipts", () => {
  const first = { ...suite(), shard: "1/2" };
  const second: SuiteResult = {
    ...suite(),
    shard: "2/2",
    registered: ["second"],
    outcomes: [{ name: "second", status: "passed", coverage: {} }],
  };
  const merged = mergeBaselineShards(first, [second]);
  expect(merged.complete).toBe(true);
  expect(merged.registered).toEqual(["owner", "second"]);
  expect(merged.outcomes).toEqual([...first.outcomes, ...second.outcomes]);

  const duplicate = mergeBaselineShards(first, [{ ...first, shard: "2/2" }]);
  expect(duplicate.complete).toBe(false);
  expect(duplicate.errors[0]).toContain("registered in multiple");

  for (const receipt of [
    { ...second, shard: "2/3" },
    { ...second, runId: "stale" },
  ]) {
    const invalid = mergeBaselineShards(first, [receipt]);
    expect(invalid.complete).toBe(false);
    expect(invalid.errors[0]).toContain("execution fingerprints");
  }
});

const statusRoute = "/api/auth/get-session";
const statusIdentity = ["GET", statusRoute, "change-status", []];
const statusCandidate = {
  id: `wire:${digest(JSON.stringify(statusIdentity)).slice(0, 24)}`,
  kind: "wire",
  method: "GET",
  route: statusRoute,
  operator: "change-status",
  pointer: [],
  scenario: "owner",
};

function exactStatusReceipt(runId: string, dispatch = 0) {
  const request = { actor: "reader", dispatch, method: "GET", route: statusRoute, redirectHop: 0 };
  return {
    event: "wire-exact-status",
    runId,
    scenario: "owner",
    reference: { request: { ...request }, status: 200 },
    candidate: { request: { ...request }, status: 200 },
  };
}

const headerName = "x-fixture";
const headerCandidate = {
  ...statusCandidate,
  operator: "drop-header",
  pointer: [headerName],
  id: `wire:${digest(JSON.stringify(["GET", statusRoute, "drop-header", [headerName]])).slice(0, 24)}`,
};

function exactHeaderReceipt(runId: string, dispatch = 0) {
  const { candidate, reference, scenario } = exactStatusReceipt(runId, dispatch);
  return {
    event: "wire-exact-header",
    runId,
    scenario,
    header: headerName,
    reference: { request: reference.request },
    candidate: { request: candidate.request },
  };
}

const cookieCandidate = {
  ...statusCandidate,
  operator: "drop-cookie",
  pointer: ["fixture_session"],
  id: `wire:${digest(JSON.stringify(["GET", statusRoute, "drop-cookie", ["fixture_session"]])).slice(0, 24)}`,
};

function exactCookieReceipt(runId: string, dispatch = 0) {
  const { header: _header, ...receipt } = exactHeaderReceipt(runId, dispatch);
  return {
    ...receipt,
    event: "wire-exact-cookie",
    id: cookieCandidate.id,
    operator: cookieCandidate.operator,
  };
}

const pendingCookie = {
  method: "GET",
  route: statusRoute,
  scenario: "owner",
  operator: "drop-cookie",
  ordinal: 1,
} as const;

test("redacted cookie discovery preserves distinct obligations without journaled names or replays", async () => {
  const directory = await mkdtemp(join(tmpdir(), "alibi-pending-cookie-"));
  const eventsPath = join(directory, "events.jsonl");
  try {
    vi.stubEnv("COMPAT_ASSURANCE_EVENTS", eventsPath);
    vi.stubEnv("COMPAT_ASSURANCE_RUN_ID", "pending-cookie-run");
    vi.stubEnv("COMPAT_ASSURANCE_DISCOVER_WIRE", "1");
    const names = ["fixture_multi-first", "fixture_multi-second"];
    const request = new Request(`http://localhost${statusRoute}`);
    setAssurancePhase("owner", "TS");
    for (const name of [names[0]!, names[1]!, names[0]!]) {
      const response = new Response(null, {
        headers: { "set-cookie": `${name}=placeholder; HttpOnly` },
      });
      await mutateTransport(request, response);
    }
    const journal = await readFile(eventsPath, "utf8");
    for (const name of names) {
      expect(journal).not.toContain(name);
      expect(journal).not.toContain(digest(name));
      const target = { ...pendingCookie, pointer: [name] };
      const id = wireMutationId(target);
      expect(journal).not.toContain(id);
      expect(
        wireMutationSchema.safeParse({
          method: target.method,
          route: target.route,
          scenario: target.scenario,
          operator: target.operator,
          pointer: target.pointer,
          kind: "wire",
          id,
        }).success,
      ).toBe(false);
    }
    expect(journal).not.toContain("placeholder");
    const events = journal
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(events.filter(({ event }) => event === "wire-pending-cookie")).toEqual(
      [1, 2].flatMap((ordinal) =>
        ["drop-cookie", "drop-http-only"].map((operator) => ({
          event: "wire-pending-cookie",
          runId: "pending-cookie-run",
          target: { ...pendingCookie, operator, ordinal },
        })),
      ),
    );
    expect(
      events
        .filter(({ event }) => event === "wire-candidate")
        .map(({ candidate }) => candidate.operator),
    ).toEqual(["change-status"]);
  } finally {
    vi.unstubAllEnvs();
    await rm(directory, { recursive: true, force: true });
  }
});

test("suite receipts restore streamed journals and reject changed bytes", async () => {
  const directory = await mkdtemp(join(tmpdir(), "alibi-assurance-journal-"));
  try {
    const receiptPath = join(directory, "suite.json");
    const journalPath = join(directory, "events.jsonl");
    const original = suite();
    const { registered, outcomes, wireCandidates, wireReceipts, exactJsonPairs, ...metadata } =
      original;
    await writeJSON(receiptPath, original);
    expect(await readSuiteReceipt(directory)).toEqual(original);

    const body = { message: `${"x".repeat(65_536)}\u2028line\u2029paragraph` };
    const exact = {
      event: "wire-exact-json",
      runId: original.runId,
      scenario: registered[0],
      method: "GET",
      route: "/api/auth/reference",
      actual: body,
      expected: body,
      model: true,
    };
    const events = [
      ...registered.map((name) => ({ event: "registered", runId: original.runId, name })),
      ...outcomes.map((outcome) => ({ ...outcome, event: "finished", runId: original.runId })),
      exact,
      exactStatusReceipt(original.runId),
      exactHeaderReceipt(original.runId),
      exactCookieReceipt(original.runId),
      { event: "wire-pending-cookie", runId: original.runId, target: pendingCookie },
    ];
    const journal = events.map((event) => JSON.stringify(event)).join("\n") + "\n";
    await writeFile(journalPath, journal);
    await writeJSON(receiptPath, { ...metadata, journalDigest: digest(journal) });
    expect(await readSuiteReceipt(directory)).toMatchObject({
      ...metadata,
      registered,
      outcomes,
      wireCandidates,
      wireReceipts,
      exactJsonPairs: [...(exactJsonPairs ?? []), exact],
      exactStatusPairs: [exactStatusReceipt(original.runId)],
      exactHeaderPairs: [exactHeaderReceipt(original.runId)],
      exactCookiePairs: [exactCookieReceipt(original.runId)],
      pendingWireCookies: [pendingCookie],
    });

    await writeFile(journalPath, journal + "\n");
    await expect(readSuiteReceipt(directory)).rejects.toThrow("Suite journal digest");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

const mutation: Mutation = {
  id: "drop-result",
  kind: "wire",
  route: "/api/auth/ok",
  method: "GET",
  operator: "drop-field",
  pointer: ["ok"],
  scenario: "owner",
};

test("focused mutation replay opens only the baseline files of its selected scenarios", () => {
  const baseline = suite();
  baseline.paths = ["tests"];
  baseline.outcomes[0]!.file = "tests/owner.test.ts";
  baseline.outcomes.push(
    { name: "same file", status: "passed", file: "tests/owner.test.ts", coverage: {} },
    { name: "other file", status: "passed", file: "tests/other.test.ts", coverage: {} },
  );
  expect(focusedReplayPaths(baseline, ["owner", "same file", "other file"])).toEqual([
    "tests/owner.test.ts",
    "tests/other.test.ts",
  ]);
  expect(focusedReplayPaths(baseline, ["owner", "missing"])).toEqual(baseline.paths);
  baseline.outcomes[0]!.file = "../foreign.test.ts";
  expect(focusedReplayPaths(baseline, ["owner"])).toEqual(baseline.paths);
});

test("wire replays keep multiple registered witnesses across independent files", () => {
  const baseline = suite();
  for (const name of ["second", "third", "fourth", "unobserved"]) {
    baseline.registered.push(name);
    baseline.outcomes.push({ name, status: "passed", coverage: {} });
  }
  baseline.wireCandidates = [
    { ...mutation, scenario: "unregistered" },
    { ...mutation, scenario: "owner" },
    { ...mutation, id: "another-mutation", scenario: "unobserved" },
    { ...mutation, scenario: "second" },
    { ...mutation, scenario: "third" },
    { ...mutation, scenario: "fourth" },
  ];
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [],
    surfaces: [],
    mutations: [],
  };
  const plan = planMutationScenarios(inventory, baseline, [mutation]);
  expect(plan.get(mutation.id)).toEqual(["owner", "second", "third"]);
});

test("mutation detection requires a reached behavioral failure and clean matching execution", () => {
  const baseline = suite();
  const candidate = suite();
  candidate.code = 1;
  candidate.outcomes[0] = {
    name: "owner",
    status: "failed",
    phase: "Rust",
    failure: "comparison",
    coverage: baseline.outcomes[0]!.coverage,
  };
  candidate.wireReceipts = [{ id: mutation.id, scenario: "owner", changed: true }];
  expect(classifyMutation(mutation, baseline, candidate).status).toBe("killed");

  for (const change of [
    (value: SuiteResult) => {
      value.timedOut = true;
    },
    (value: SuiteResult) => {
      value.complete = false;
    },
    (value: SuiteResult) => {
      value.runId = "another-run";
    },
    (value: SuiteResult) => {
      value.harnessDigest = "older-harness";
    },
    (value: SuiteResult) => {
      value.inventoryDigest = "older-source";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.failure = "scenario";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.failure = "invalid-sequence";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.phase = "TS";
    },
    (value: SuiteResult) => {
      value.wireReceipts = [{ id: mutation.id, scenario: "unrelated", changed: true }];
    },
  ]) {
    const invalid = structuredClone(candidate);
    change(invalid);
    expect(classifyMutation(mutation, baseline, invalid).status).toBe("inconclusive");
  }

  const survivor = suite();
  survivor.wireReceipts = candidate.wireReceipts;
  expect(classifyMutation(mutation, baseline, survivor).status).toBe("survived");

  survivor.wireReceipts = [{ id: mutation.id, scenario: "owner", changed: false }];
  expect(classifyMutation(mutation, baseline, survivor).status).toBe("no-change");
  expect(classifyMutation(mutation, baseline, suite()).status).toBe("not-reached");

  const sourceMutation: Mutation = {
    id: "loaded#omit-effect:1:2",
    kind: "source",
    source: "loaded",
    sourceHash: digest("loaded"),
    start: 1,
    end: 2,
    original: "x",
    replacement: "undefined",
    operator: "omit-effect",
    line: 1,
  };
  const sourceCandidate = structuredClone(candidate);
  sourceCandidate.wireReceipts = [];
  sourceCandidate.outcomes[0]!.coverage.Rust = {
    ...baseline.outcomes[0]!.coverage.TS!,
    mutation: sourceMutation.id,
    mutationHits: 1,
  };
  expect(classifyMutation(sourceMutation, baseline, sourceCandidate).status).toBe("killed");

  const compact = structuredClone(sourceCandidate);
  compact.outcomes[0]!.coverage.Rust = {
    ...compact.outcomes[0]!.coverage.Rust!,
    hits: {},
    mutationCountersOnly: true,
  };
  expect(classifyMutation(sourceMutation, baseline, compact)).toEqual(
    classifyMutation(sourceMutation, baseline, sourceCandidate),
  );
  for (const role of ["TS", "Rust"] as const) {
    const purportedPristine = structuredClone(baseline);
    purportedPristine.outcomes[0]!.coverage[role] = {
      ...baseline.outcomes[0]!.coverage.TS!,
      hits: {},
      mutationCountersOnly: true,
    };
    expect(cleanSuite(purportedPristine)).toBe(false);
  }

  const broader = structuredClone(baseline);
  broader.registered.push("unrelated");
  broader.outcomes.push({ name: "unrelated", status: "passed", coverage: {} });
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [],
    surfaces: [
      { id: "loaded#branch:0:0", source: "loaded", kind: "branch", name: "arm 0", line: 1 },
    ],
    mutations: [],
  };
  const plan = planMutationScenarios(inventory, broader, [sourceMutation, mutation]);
  expect(plan.get(sourceMutation.id)).toEqual(["owner"]);
  expect(plan.get(mutation.id)).toEqual(["owner"]);

  const shared = structuredClone(broader);
  shared.registered.push("required", "fourth");
  shared.outcomes.push(
    { name: "required", status: "passed", coverage: {} },
    { name: "fourth", status: "passed", coverage: {} },
  );
  const contracts = new Map([[sourceMutation.id, ["required", "unselected"]]]);
  const withOwners = planMutationScenarios(
    inventory,
    shared,
    [sourceMutation, mutation],
    contracts,
  );
  expect(withOwners.get(sourceMutation.id)).toEqual(["required"]);
  expect(withOwners.get(mutation.id)).toEqual(["owner"]);
  expect(classifyMutation(sourceMutation, broader, sourceCandidate).status).toBe("inconclusive");
  expect(
    classifyMutation(sourceMutation, broader, sourceCandidate, plan.get(sourceMutation.id)).status,
  ).toBe("killed");
  expect(classifyMutation(sourceMutation, broader, sourceCandidate, ["unrelated"]).status).toBe(
    "inconclusive",
  );
  expect(classifyMutation(mutation, broader, candidate, plan.get(mutation.id)).status).toBe(
    "killed",
  );
  expect(classifyMutation(mutation, broader, survivor, plan.get(mutation.id)).status).toBe(
    "inconclusive",
  );

  for (const change of [
    (value: SuiteResult) => {
      delete value.outcomes[0]!.coverage.Rust;
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.coverage.Rust!.mutation = "another-mutation";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.coverage.Rust!.runId = "another-run";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.coverage.Rust!.inventoryDigest = "older-source";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.coverage.Rust!.scenario = "unrelated";
    },
    (value: SuiteResult) => {
      value.outcomes[0]!.coverage.Rust!.mutationHits = 0;
    },
  ]) {
    const invalid = structuredClone(sourceCandidate);
    change(invalid);
    expect(classifyMutation(sourceMutation, baseline, invalid).status).toBe("inconclusive");
  }
});

test("coverage reports retain unloaded branches and new upstream obligations, and reject stale acknowledgements", () => {
  const source = (id: string): Source => ({
    id,
    package: "upstream",
    path: `${id}.mjs`,
    origin: "published",
    sha256: digest(id),
  });
  const inventory: Inventory = {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: "inventory",
    sources: [source("loaded")],
    surfaces: [
      {
        id: "loaded#branch:0:0",
        source: "loaded",
        kind: "branch",
        name: "arm 0",
        line: 1,
      },
      {
        id: "existing-option",
        source: "loaded",
        kind: "option",
        name: "ExistingOptions.revoke",
        line: 1,
      },
    ],
    mutations: [
      {
        id: "loaded#omit-effect:1:2",
        source: "loaded",
        sourceHash: digest("loaded"),
        start: 1,
        end: 2,
        original: "x",
        replacement: "undefined",
        operator: "omit-effect",
        line: 1,
      },
    ],
  };
  const sourceMutation = inventory.mutations[0]!;
  const policy = {
    schemaVersion: 1,
    upstreamVersion: upstreamPin.version,
    commit: upstreamPin.commit,
    excludedPackages: [],
    excludedSurfaces: [],
    equivalentMutations: [],
    contracts: [
      {
        id: "revocation",
        claim: "Revocation removes the persisted session.",
        upstream: [{ source: "loaded", kind: "option", name: "ExistingOptions.revoke" }],
        scenarios: ["owner"],
        mutations: [sourceMutation.id],
      },
    ],
  };
  const passing = suite();
  const controls = {
    runId: passing.runId,
    harnessDigest: passing.harnessDigest,
    code: 0,
    timedOut: false,
  };
  const execution = suite();
  execution.code = 1;
  execution.outcomes[0] = {
    name: "owner",
    status: "failed",
    phase: "Rust",
    failure: "comparison",
    coverage: {
      Rust: {
        ...passing.outcomes[0]!.coverage.TS!,
        mutation: sourceMutation.id,
        mutationHits: 1,
      },
    },
  };
  const campaign: Campaign = {
    schemaVersion: 1,
    runId: "run",
    inventoryDigest: "inventory",
    baseline: suite(),
    confirmation: suite(),
    universe: [sourceMutation.id],
    selected: [sourceMutation.id],
    results: [
      {
        id: sourceMutation.id,
        kind: "source",
        status: "killed",
        killingScenarios: ["owner"],
        execution,
      },
    ],
    notRun: [],
    errors: [],
  };
  const fresh = () => structuredClone({ inventory, policy, passing, campaign, controls });
  const report = (fixture = fresh()) =>
    assuranceReport(
      fixture.inventory,
      fixture.policy,
      fixture.passing,
      fixture.campaign,
      "parity",
      { controls: fixture.controls, candidateBuiltByRun: true },
    );
  const complete = report();
  expect(complete.status).toBe("complete-within-declared-scope");
  expect(complete.errors).toEqual([]);
  expect(complete.summary.provenContracts).toBe(1);
  expect(complete.summary.mutationDetections).toBe(1);
  expect(complete.branches).toEqual({ total: 1, reached: 1, missing: [] });

  expect(complete.summary.pendingCookieMutations).toBe(0);
  expect(complete.unresolvedMutations).toEqual([]);

  const pendingOnly = fresh();
  pendingOnly.campaign.baseline.pendingWireCookies = [
    pendingCookie,
    { ...pendingCookie, ordinal: 2 },
  ];
  const pendingReport = report(pendingOnly);
  expect(pendingReport.errors).toEqual([]);
  expect(pendingReport.status).toBe("incomplete");
  expect(pendingReport.summary.pendingCookieMutations).toBe(2);
  expect(pendingReport.summary.unresolvedMutations).toBe(2);
  expect(pendingReport.unresolvedMutations).toEqual(
    pendingReport.pendingCookieMutations.map(({ id }) => id),
  );
  expect(pendingReport.pendingCookieMutations).toMatchObject(
    pendingOnly.campaign.baseline.pendingWireCookies,
  );

  const scoped = (backend: "sqlx" | "seaorm" = "sqlx") => {
    const { inventory, policy, passing, campaign, controls } = fresh();
    const scope: ReferenceScope = {
      schemaVersion: 1,
      inventoryDigest: digest("inventory"),
      harnessDigest: digest("harness"),
      sourceDigest: digest("build sources"),
      node: { runtime: digest("Node 24.20"), executable: digest("node binary") },
      environmentDigest: digest("environment"),
      selectionDigest: digest("selection"),
    };
    inventory.digest = scope.inventoryDigest;
    campaign.inventoryDigest = scope.inventoryDigest;
    campaign.runId = "reference";
    const bind = (phase: SuiteResult, runId: string) => {
      phase.harnessDigest = scope.harnessDigest;
      phase.inventoryDigest = scope.inventoryDigest;
      phase.referenceScopeDigest = referenceScopeDigest(scope);
      phase.runId = runId;
      for (const outcome of phase.outcomes) {
        outcome.file = phase.paths[0];
        for (const coverage of Object.values(outcome.coverage)) {
          coverage.runId = runId;
          coverage.inventoryDigest = phase.inventoryDigest;
        }
      }
    };
    bind(passing, backend);
    for (const phase of [campaign.baseline, campaign.confirmation!]) {
      phase.outcomes[0]!.coverage.Rust = { ...phase.outcomes[0]!.coverage.TS! };
      bind(phase, "reference");
    }
    bind(campaign.results[0]!.execution!, "reference");
    return {
      inventory,
      policy,
      parity: {
        suite: passing,
        mode: "parity" as const,
        candidateBuiltByRun: true,
        candidateBackend: backend as typeof backend | undefined,
        controls: { ...controls, runId: backend, harnessDigest: scope.harnessDigest },
        referenceScope: scope,
      },
      reference: {
        scope: structuredClone(scope),
        controls: { ...controls, runId: "reference", harnessDigest: scope.harnessDigest },
        campaign,
        receiptDigest: digest("verified reference receipts"),
      },
    };
  };
  const sharedReport = (fixture = scoped()) =>
    assuranceReportForRuns(
      fixture.inventory,
      fixture.policy,
      [fixture.parity],
      {},
      fixture.reference,
    );
  const attached = sharedReport();
  expect(attached.reference).toEqual({
    runId: "reference",
    receiptDigest: digest("verified reference receipts"),
  });
  expect(attached.runIds).toEqual(["sqlx"]);
  const seaorm = sharedReport(scoped("seaorm"));
  expect(seaorm.reference).toEqual(attached.reference);
  expect(seaorm.runIds).toEqual(["seaorm"]);
  expect(seaorm.summary.mutationDetections).toBe(1);
  expect(attached.summary.mutationDetections).toBe(1);
  expect(attached.summary.provenContracts).toBe(1);
  expect(attached.errors).toEqual([]);

  const scopedPending = scoped();
  scopedPending.reference.campaign.baseline.pendingWireCookies = [pendingCookie];
  const pendingAttachment = sharedReport(scopedPending);
  expect(pendingAttachment.reference).toEqual(attached.reference);
  expect(pendingAttachment.errors).toEqual([]);
  expect(pendingAttachment.summary.pendingCookieMutations).toBe(1);
  expect(pendingAttachment.summary.unresolvedMutations).toBe(1);
  expect(pendingAttachment.status).toBe("incomplete");

  const exactStatusScope = scoped();
  const statusCampaign = exactStatusScope.reference.campaign;
  statusCampaign.baseline.wireCandidates.push(statusCandidate);
  statusCampaign.universe.push(statusCandidate.id);
  statusCampaign.notRun.push(statusCandidate.id);
  statusCampaign.baseline.exactStatusPairs = [exactStatusReceipt(statusCampaign.runId)];
  const confirmedStatus = statusCampaign.confirmation!;
  const managedStatus = exactStatusScope.parity.suite;
  const checkStatus = (expected: number) => {
    const report = sharedReport(exactStatusScope);
    expect(report.errors).toEqual([]);
    expect(report.summary.exactStatusMutationDetections).toBe(expected);
    expect(report.summary.mutationDetections).toBe(1 + expected);
    expect(report.unresolvedMutations.includes(statusCandidate.id)).toBe(expected === 0);
  };
  managedStatus.exactStatusPairs = [exactStatusReceipt(managedStatus.runId)];
  checkStatus(0); // Baseline-only reference evidence.
  confirmedStatus.exactStatusPairs = [exactStatusReceipt(statusCampaign.runId, 1)];
  checkStatus(0); // Both phases saw the route, but at different dispatches.
  confirmedStatus.exactStatusPairs = [exactStatusReceipt(statusCampaign.runId)];
  checkStatus(1);
  delete managedStatus.exactStatusPairs;
  checkStatus(0); // The attached candidate must also exercise the exact comparator gate.
  managedStatus.exactStatusPairs = [exactStatusReceipt(managedStatus.runId, 1)];
  checkStatus(0);

  statusCampaign.baseline.wireCandidates.push(headerCandidate);
  statusCampaign.universe.push(headerCandidate.id);
  statusCampaign.notRun.push(headerCandidate.id);
  statusCampaign.baseline.exactHeaderPairs = [exactHeaderReceipt(statusCampaign.runId)];
  const checkHeader = (expected: number) => {
    const report = sharedReport(exactStatusScope);
    expect(report.errors).toEqual([]);
    expect(report.summary.exactHeaderMutationDetections).toBe(expected);
    expect(report.summary.exactStatusMutationDetections).toBe(1);
    expect(report.summary.mutationDetections).toBe(2 + expected);
    expect(report.unresolvedMutations.includes(headerCandidate.id)).toBe(expected === 0);
  };
  managedStatus.exactStatusPairs = [exactStatusReceipt(managedStatus.runId)];
  managedStatus.exactHeaderPairs = [exactHeaderReceipt(managedStatus.runId)];
  checkHeader(0);
  confirmedStatus.exactHeaderPairs = [exactHeaderReceipt(statusCampaign.runId)];
  checkHeader(1);
  managedStatus.exactHeaderPairs = [exactHeaderReceipt(managedStatus.runId, 1)];
  checkHeader(0);
  managedStatus.exactHeaderPairs = [
    { ...exactHeaderReceipt(managedStatus.runId), header: "set-cookie" },
  ];
  expect(sharedReport(exactStatusScope).summary.exactHeaderMutationDetections).toBe(0);
  expect(sharedReport(exactStatusScope).reference).toBeUndefined();

  delete managedStatus.exactHeaderPairs;
  statusCampaign.baseline.wireCandidates.push(cookieCandidate);
  statusCampaign.universe.push(cookieCandidate.id);
  statusCampaign.notRun.push(cookieCandidate.id);
  statusCampaign.baseline.exactCookiePairs = [exactCookieReceipt(statusCampaign.runId)];
  const checkCookie = (expected: number) => {
    const report = sharedReport(exactStatusScope);
    expect(report.errors).toEqual([]);
    expect(report.summary.exactCookieMutationDetections).toBe(expected);
    expect(report.unresolvedMutations.includes(cookieCandidate.id)).toBe(expected === 0);
  };
  managedStatus.exactCookiePairs = [exactCookieReceipt(managedStatus.runId)];
  checkCookie(0);
  confirmedStatus.exactCookiePairs = [exactCookieReceipt(statusCampaign.runId)];
  checkCookie(1);
  managedStatus.exactCookiePairs = [exactCookieReceipt(managedStatus.runId, 1)];
  checkCookie(0);
  managedStatus.exactCookiePairs = [
    { ...exactCookieReceipt(managedStatus.runId), operator: "drop-http-only" },
  ];
  checkCookie(0);

  for (const invalidate of [
    ({ parity }: ReturnType<typeof scoped>) => {
      parity.candidateBuiltByRun = false;
    },
    ({ parity }: ReturnType<typeof scoped>) => {
      parity.candidateBackend = undefined;
    },
    ({ parity }: ReturnType<typeof scoped>) => {
      parity.suite.outcomes[0]!.status = "failed";
    },
    ({ parity }: ReturnType<typeof scoped>) => {
      parity.suite.outcomes[0]!.file = "tests/foreign.test.ts";
    },
    ({ parity }: ReturnType<typeof scoped>) => {
      delete parity.suite.referenceScopeDigest;
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.scope.environmentDigest = digest("other env");
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.scope.selectionDigest = digest("other selection");
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.scope.sourceDigest = digest("other build");
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.scope.node.runtime = digest("other Node");
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.controls.runId = "foreign";
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      delete reference.campaign.confirmation;
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.campaign.confirmation!.runId = "foreign";
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      delete reference.campaign.baseline.outcomes[0]!.coverage.Rust;
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.campaign.results[0]!.execution!.referenceScopeDigest = digest("foreign");
    },
    ({ reference }: ReturnType<typeof scoped>) => {
      reference.campaign.results[0]!.killingScenarios = ["foreign"];
    },
  ]) {
    const fixture = scoped();
    invalidate(fixture);
    const rejected = sharedReport(fixture);
    expect(rejected.errors).toContain(
      "Shared reference campaign did not match a clean managed parity scope",
    );
    expect(rejected.reference).toBeUndefined();
    expect(rejected.summary.mutationDetections).toBe(0);
  }

  const testText = [
    'import { it } from "vitest";',
    'it("upstream", () => {});',
    'it("another", () => {});',
    'it.each([["a"], ["b"]])("matrix %s", (argument) => {});',
    'it.each(["a", "b", "c"])("scalar %s", (argument) => {});',
    'it.each([new URLSearchParams({error: "one"}), new URLSearchParams()])("params %s", (argument) => {});',
    'it.for([["a", true], ["b", false]] as const)("row %s", async ([label, value]) => {});',
    'const withTmpdir = it.extend({ tmpdir: async ({}, use) => use("workspace") });',
    'withTmpdir.for([{ ext: ".ts" }, { ext: ".mjs" }])("fixture row $ext", async ({ ext }, { tmpdir, expect }) => {});',
    'const label = "fixed";',
    'it.each([{ label }, { label: "literal" }])("object $label", ({ label }) => {});',
  ].join("\n");
  const pinnedSource = {
    id: "git:packages/example/src/pinned.test.ts",
    package: "example",
    path: "packages/example/src/pinned.test.ts",
    sha256: digest(testText),
    origin: "repository" as const,
  };
  const pinnedSurfaces = sourceSurfaces(pinnedSource, testText);
  const nativeSuite = suite();
  nativeSuite.outcomes[0]!.pinnedTests = pinnedSurfaces.map((surface) => ({
    id: surface.id,
    sourceSha256: pinnedSource.sha256,
    snippetSha256: surface.snippetHash!,
    ...(surface.literalRows ? { rows: surface.literalRows } : {}),
  }));
  const pinnedInventory = {
    ...inventory,
    sources: [...inventory.sources, pinnedSource],
    surfaces: [...inventory.surfaces, ...pinnedSurfaces],
  };
  const pinnedReport = () =>
    assuranceReport(pinnedInventory, policy, nativeSuite, undefined, "parity", {
      controls,
      candidateBuiltByRun: true,
    });
  expect(pinnedReport().pinnedTestMappings).toEqual([
    ...pinnedSurfaces
      .map(({ id }) => ({ id, scenarios: ["owner"] }))
      .sort((a, b) => a.id.localeCompare(b.id)),
  ]);
  for (const [title, rows] of [
    ["matrix %s", 2],
    ["scalar %s", 3],
    ["params %s", 2],
    ["object $label", 2],
    ["row %s", 2],
    ["fixture row $ext", 2],
  ] as const) {
    const proof = nativeSuite.outcomes[0]!.pinnedTests.find((proof) => proof.id.endsWith(title))!;
    expect(proof.rows).toBe(rows);
    proof.rows = rows - 1;
    expect(pinnedReport().errors).toContain("owner: invalid pinned upstream test identity");
    proof.rows = rows;
  }
  nativeSuite.outcomes[0]!.pinnedTests[1]!.snippetSha256 = "0".repeat(64);
  const mismatched = pinnedReport();
  expect(mismatched.pinnedTestMappings).toEqual([]);
  expect(mismatched.errors).toContain("owner: invalid pinned upstream test identity");

  const secondId = "second-run";
  const secondMutation = { ...sourceMutation, id: "loaded#omit-effect:3:4", start: 3, end: 4 };
  const sharedInventory = { ...inventory, mutations: [...inventory.mutations, secondMutation] };
  const firstCampaign = {
    ...campaign,
    universe: [sourceMutation.id, secondMutation.id],
    notRun: [secondMutation.id],
  };
  const withSecondRun = (input: SuiteResult) => {
    const result = structuredClone(input);
    result.runId = secondId;
    for (const outcome of result.outcomes) {
      for (const coverage of Object.values(outcome.coverage)) {
        coverage.runId = secondId;
        if (coverage.mutation) coverage.mutation = secondMutation.id;
      }
    }
    return result;
  };
  const firstRun = {
    suite: passing,
    campaign: firstCampaign,
    mode: "parity" as const,
    controls,
    candidateBuiltByRun: true,
  };
  const secondRun = {
    suite: withSecondRun(passing),
    campaign: {
      ...firstCampaign,
      runId: secondId,
      baseline: withSecondRun(firstCampaign.baseline),
      confirmation: withSecondRun(firstCampaign.confirmation!),
      selected: [secondMutation.id],
      notRun: [sourceMutation.id],
      results: [
        { ...campaign.results[0]!, id: secondMutation.id, execution: withSecondRun(execution) },
      ],
    },
    mode: "parity" as const,
    controls: { ...controls, runId: secondId },
    candidateBuiltByRun: true,
  };
  const combined = assuranceReportForRuns(sharedInventory, policy, [firstRun, secondRun]);
  expect(combined.status).toBe("complete-within-declared-scope");
  expect(combined.runIds).toEqual(["run", secondId]);
  expect(combined.summary).toMatchObject({ scenarios: 1, passed: 1, mutationDetections: 2 });
  expect(assuranceReportForRuns(sharedInventory, policy, [firstRun]).unresolvedMutations).toEqual([
    secondMutation.id,
  ]);
  expect(
    assuranceReportForRuns(sharedInventory, policy, [firstRun, { ...secondRun, controls }])
      .unresolvedMutations,
  ).toEqual([secondMutation.id]);
  expect(
    assuranceReportForRuns(sharedInventory, policy, [
      firstRun,
      { ...secondRun, campaign: { ...secondRun.campaign, confirmation: passing } },
    ]).unresolvedMutations,
  ).toEqual([secondMutation.id]);

  const duplicateOption = { ...inventory.surfaces[1]!, id: "existing-overloaded-option" };
  const overloadedInventory = {
    ...inventory,
    surfaces: [...inventory.surfaces, duplicateOption],
  };
  const ambiguous = assuranceReportForRuns(overloadedInventory, policy, [
    { ...firstRun, campaign },
  ]);
  expect(ambiguous.summary.unmapped).toBe(2);
  expect(ambiguous.contracts[0]!.gaps[0]).toContain("resolves to 2 records");
  const explicitPolicy = {
    ...policy,
    contracts: [
      {
        ...policy.contracts[0],
        upstream: [{ id: inventory.surfaces[1]!.id }, { id: duplicateOption.id }],
      },
    ],
  };
  expect(
    assuranceReportForRuns(overloadedInventory, explicitPolicy, [{ ...firstRun, campaign }]).status,
  ).toBe("complete-within-declared-scope");

  const missingRoute = assuranceReport(inventory, policy, passing, campaign, "parity", {
    controls,
    routeGaps: { stripe: ["GET /subscription/list"] },
    candidateBuiltByRun: true,
  });
  expect(missingRoute.status).toBe("incomplete");
  expect(missingRoute.missingRoutes).toEqual([
    { plugin: "stripe", route: "GET /subscription/list" },
  ]);

  const prebuilt = assuranceReport(inventory, policy, passing, campaign, "parity", { controls });
  expect(prebuilt.status).toBe("incomplete");
  expect(prebuilt.errors).toContain(
    "The assurance run did not build the Rust fixture from the recorded inputs",
  );

  const controlError = "Missing, stale or failing harness negative controls";
  expect(assuranceReport(inventory, policy, passing, campaign, "parity").errors).toContain(
    controlError,
  );

  for (const invalid of [
    { ...controls, runId: "older-run" },
    { ...controls, harnessDigest: "edited-checker" },
    { ...controls, code: 1 },
    { ...controls, timedOut: true },
  ]) {
    expect(
      assuranceReport(inventory, policy, passing, campaign, "parity", { controls: invalid }).errors,
    ).toContain(controlError);
  }

  const expanded = fresh();
  expanded.inventory.sources.push(source("never-imported"));
  expanded.inventory.surfaces.push(
    {
      id: "never-imported#branch:0:0",
      source: "never-imported",
      kind: "branch",
      name: "arm 0",
      line: 1,
    },
    {
      id: "new-option",
      source: "never-imported",
      kind: "option",
      name: "NewOptions.revoke",
      line: 1,
    },
  );
  const uncovered = report(expanded);
  expect(uncovered.status).toBe("incomplete");
  expect(uncovered.branches).toEqual({
    total: 2,
    reached: 1,
    missing: ["never-imported#branch:0:0"],
  });
  expect(uncovered.unmapped).toEqual(["new-option"]);

  const staleFixture = fresh();
  staleFixture.passing.outcomes[0]!.coverage.TS!.runId = "previous-run";
  const stale = report(staleFixture);
  expect(stale.errors).toContain("owner: mismatched upstream branch evidence");
  expect(stale.summary.reachedBranchArms).toBe(0);

  const failed = fresh();
  failed.passing.outcomes[0]!.status = "failed";
  expect(report(failed).summary.reachedBranchArms).toBe(0);

  for (const change of [
    (value: Campaign) => {
      value.baseline.runId = "old-run";
    },
    (value: Campaign) => {
      value.confirmation!.harnessDigest = "old-harness";
    },
    (value: Campaign) => {
      value.universe = [];
    },
    (value: Campaign) => {
      value.results[0]!.status = "survived";
    },
    (value: Campaign) => {
      delete value.results[0]!.execution;
    },
  ]) {
    const invalid = fresh();
    change(invalid.campaign);
    const rejected = report(invalid);
    expect(rejected.status).toBe("incomplete");
    expect(rejected.errors).toContain(
      "Mutation campaign did not have matching provenance and clean baseline/confirmation",
    );
    expect(rejected.unresolvedMutations).toContain(sourceMutation.id);
    expect(rejected.summary.passed).toBe(1);
    expect(rejected.summary.reachedBranchArms).toBe(1);
    expect(rejected.summary.mutationDetections).toBe(0);
  }

  const unrun = fresh();
  unrun.campaign.selected = [];
  unrun.campaign.results = [];
  unrun.campaign.notRun = [sourceMutation.id];
  const incomplete = report(unrun);
  expect(incomplete.errors).toEqual([]);
  expect(incomplete.status).toBe("incomplete");
  expect(incomplete.unresolvedMutations).toEqual([sourceMutation.id]);
  expect(incomplete.summary.provenContracts).toBe(0);
});

test("generated logs replay exactly and reduction preserves the failure prerequisites", async () => {
  const generated = generateCase(42, 20);
  expect(generatedCaseSchema.parse(JSON.parse(JSON.stringify(generated)))).toEqual(
    generateCase(42, 20),
  );
  expect(generateCase(43, 20).actions).not.toEqual(generated.actions);

  const reduced = await reduceActions(generated.actions, async (actions) => {
    const created = actions.findIndex(
      (action) => action.kind === "signup" && action.session === "s0",
    );
    const deleted = actions.findIndex((action) => action.kind === "delete");
    return created >= 0 && deleted > created;
  });
  expect(reduced.exhausted).toBe(false);
  expect(reduced.actions.map((action) => action.kind)).toEqual(["signup", "delete"]);
});

test("a subprocess timeout terminates descendants that keep its output pipes open", async () => {
  const started = Date.now();
  const result = await command(
    [
      process.execPath,
      "-e",
      `require('node:child_process').spawn(process.execPath, ['-e', 'globalThis.setTimeout(() => {}, 30000)'], { stdio: 'inherit' }); globalThis.setTimeout(() => {}, 30000);`,
    ],
    { timeoutMs: 300 },
  );
  expect(result.timedOut).toBe(true);
  expect(result.code).not.toBe(0);
  expect(Date.now() - started).toBeLessThan(5000);
});

test("delayed upstream work cannot credit a later scenario's coverage", async () => {
  const scope = new CoverageScope();
  const counter = scope.counters({ hits: 0 });
  scope.active = "first-window";
  const pending = scope.run(async () => {
    counter.hits++;
    await setTimeout(20);
    counter.hits++;
  });
  expect(counter.hits).toBe(1);

  scope.reset(() => {
    counter.hits = 0;
  });
  scope.active = "next-window";
  await pending;
  expect(counter.hits).toBe(0);

  scope.run(() => {
    counter.hits++;
  });
  expect(counter.hits).toBe(1);
});

test("a dedicated Vitest worker credits only work between its coverage boundaries", async () => {
  const scope = new CoverageScope(true);
  const counter = scope.counters({ hits: 0 });
  const work = async () => {
    await setTimeout(0);
    counter.hits++;
  };
  await work();
  expect(counter.hits).toBe(0);
  scope.active = "worker-window";
  await work();
  expect(counter.hits).toBe(1);
  scope.active = null;
  await work();
  expect(counter.hits).toBe(1);
});

test("source replay workers retain scoped mutation evidence without branch receipts", async () => {
  const directory = await mkdtemp(join(tmpdir(), "alibi-compact-source-coverage-"));
  const inventoryPath = join(directory, "inventory.json");
  const mutationPath = join(directory, "variant.json");
  const programPath = join(directory, "worker.mjs");
  const utility = new URL(
    "../../reference-server/node_modules/@better-auth/core/dist/utils/string.mjs",
    import.meta.url,
  );
  const preload = new URL("../support/assurance/coverage-preload.ts", import.meta.url);
  const text = await readFile(utility, "utf8");
  const source = "npm:@better-auth/core/dist/utils/string.mjs";
  const sourceHash = digest(text);
  const original = "i === 0";
  const start = text.indexOf(original);
  expect(start).toBeGreaterThanOrEqual(0);
  const inventoryDigest = digest(text + "casing mutation fixture");
  try {
    await writeJSON(inventoryPath, {
      version: upstreamPin.version,
      commit: upstreamPin.commit,
      digest: inventoryDigest,
      sources: [{ id: source, sha256: sourceHash }],
      controlProbes: [],
    });
    const mutationId = "fixture casing mutation";
    await writeJSON(mutationPath, {
      inventoryDigest,
      mutation: {
        id: mutationId,
        source,
        sourceHash,
        start,
        end: start + original.length,
        original,
        replacement: "!(i === 0)",
      },
    });
    await writeFile(
      programPath,
      `
      const { toCamelCase } = await import(${JSON.stringify(utility.href)});
      const casing = () => toCamelCase("Safe Batch");
      const receipts = [];
      const before = casing();
      const invoke = (role) => globalThis.__compatRunClientScenario(
        role, role + " casing", casing, (receipt) => receipts.push(receipt),
      );
      const left = await invoke("TS");
      const right = await invoke("Rust");
      const after = casing();
      console.log(JSON.stringify({ values: [before, left, right, after], receipts }));
    `,
    );
    const run = async (countersOnly: boolean) => {
      const result = await command(
        [process.execPath, "--import", fileURLToPath(preload), programPath],
        {
          cwd: directory,
          timeoutMs: 15_000,
          env: {
            COMPAT_ASSURANCE_RUN_ID: "casing-fixture",
            COMPAT_ASSURANCE_INVENTORY: inventoryPath,
            COMPAT_ASSURANCE_CLIENT_WORKER: "1",
            COMPAT_ASSURANCE_SOURCE_MUTATION_PATH: mutationPath,
            COMPAT_ASSURANCE_MUTATION_COUNTERS_ONLY: countersOnly ? "1" : undefined,
          },
        },
      );
      expect(result.code, result.stderr).toBe(0);
      const { values, receipts } = JSON.parse(result.stdout);
      return { values, receipts: receipts.map((value: unknown) => coverageSchema.parse(value)) };
    };
    const complete = await run(false);
    const compact = await run(true);
    expect(compact.values).toEqual(["safeBatch", "safeBatch", "Safebatch", "safeBatch"]);
    expect(compact.values).toEqual(complete.values);
    expect(compact.receipts).toEqual(
      complete.receipts.map((receipt: ScenarioCoverage) => ({
        ...receipt,
        hits: {},
        mutationCountersOnly: true,
      })),
    );
    expect(complete.receipts[1].hits).not.toEqual({});
    expect(compact.receipts[0]).toMatchObject({ mutation: null, mutationHits: 0 });
    expect(compact.receipts[1]).toMatchObject({
      mutation: mutationId,
      mutationHits: 2,
      loaded: [source],
    });
    expect(() => mergeScenarioCoverage(complete.receipts[1], compact.receipts[1])).toThrow(
      "SDK and server coverage have mismatched provenance",
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("SDK coverage combines only with its matching server phase", () => {
  const server: ScenarioCoverage = {
    schemaVersion: 1,
    runId: "run",
    version: upstreamPin.version,
    inventoryDigest: "inventory",
    scenario: "session",
    hits: { "shared#function:0": 1, "server#branch:0:0": 2 },
    loaded: ["server", "shared"],
    mutation: "mutation",
    mutationHits: 1,
  };
  const sdk = {
    ...server,
    hits: { "shared#function:0": 3, "sdk#function:0": 2 },
    loaded: ["sdk", "shared"],
    mutationHits: 2,
  };
  expect(mergeScenarioCoverage(server, sdk)).toEqual({
    ...server,
    hits: { "shared#function:0": 4, "server#branch:0:0": 2, "sdk#function:0": 2 },
    loaded: ["sdk", "server", "shared"],
    mutationHits: 3,
  });
  expect(() => mergeScenarioCoverage(server, { ...sdk, mutation: null })).toThrow(
    "mismatched provenance",
  );
  expect(() => mergeScenarioCoverage(server, { ...sdk, scenario: "different" })).toThrow(
    "mismatched provenance",
  );
});

test.each(["x-probe", "content-type", "x-absent"])(
  "response mutation preserves fetch metadata when removing %s",
  async (header) => {
    const directory = await mkdtemp(join(tmpdir(), "compat-wire-"));
    const server = await serveFixture({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ ok: true }, { headers: { "x-probe": "present" } }),
    });
    try {
      const path = join(directory, "mutation.json");
      const eventsPath = join(directory, "events.jsonl");
      const pointer = [header];
      const id = `wire:${digest(JSON.stringify(["GET", "/api/auth/ok", "drop-header", pointer])).slice(0, 24)}`;
      await writeJSON(path, {
        id,
        kind: "wire",
        route: "/api/auth/ok",
        method: "GET",
        operator: "drop-header",
        pointer,
        scenario: "probe",
      });
      const url = new URL("/api/auth/ok", server.url).href;
      const result = await command(
        [
          "nub",
          "-e",
          `
      import { setAssurancePhase } from "./support/assurance/evidence.ts";
      import { mutateTransport } from "./support/assurance/wire.ts";
      setAssurancePhase("probe", "Rust");
      const request = new Request(process.env.COMPAT_PROBE_URL);
      const response = await mutateTransport(request, await fetch(request));
      console.log(JSON.stringify({url:response.url,cloneURL:response.clone().url,statusText:response.statusText,type:response.type,redirected:response.redirected,header:response.headers.get(process.env.COMPAT_PROBE_HEADER),body:await response.json()}));
    `,
        ],
        {
          env: {
            COMPAT_ASSURANCE_WIRE_MUTATION: path,
            COMPAT_PROBE_URL: url,
            COMPAT_PROBE_HEADER: header,
            COMPAT_ASSURANCE_EVENTS: eventsPath,
            COMPAT_ASSURANCE_RUN_ID: "header-probe",
            COMPAT_ASSURANCE_DISCOVER_WIRE: undefined,
          },
        },
      );
      expect(result.code, result.stderr).toBe(0);
      expect(JSON.parse(await readFile(eventsPath, "utf8"))).toMatchObject({
        event: "wire-receipt",
        id,
        changed: header !== "x-absent",
      });

      const native = await fetch(url);
      expect(JSON.parse(result.stdout)).toEqual({
        url,
        cloneURL: url,
        statusText: native.statusText,
        type: native.type,
        redirected: native.redirected,
        header: null,
        body: { ok: true },
      });
    } finally {
      server.stop(true);
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test("a named wire request follows a fresh resource ID and applies only to its scenario", async () => {
  const directory = await mkdtemp(join(tmpdir(), "compat-wire-occurrence-"));
  try {
    const path = join(directory, "mutation.json");
    const route = "/api/auth/items/{id}";
    const pointer = ["label"];
    const occurrence = "item-read";
    const operator = "drop-field";
    const id = `wire:${digest(JSON.stringify(["GET", route, operator, pointer, "owner", occurrence])).slice(0, 24)}`;
    await writeJSON(path, {
      id,
      kind: "wire",
      route,
      method: "GET",
      operator,
      pointer,
      scenario: "owner",
      occurrence,
    });
    const result = await command(
      [
        "nub",
        "-e",
        `
      import assert from "node:assert/strict";
      import { setAssurancePhase } from "./support/assurance/evidence.ts";
      import { mutateTransport, withWireOccurrence } from "./support/assurance/wire.ts";
      const actual = new URL("http://127.0.0.1/api/auth/items/new-id");
      const different = new URL("http://127.0.0.1/api/auth/items/unrelated-id");
      const route = "/api/auth/items/{id}";
      const exchange = (url = actual) =>
        mutateTransport(new Request(url), Response.json({ id: "new-id", label: "sample" }));
      const scoped = (slot, send = exchange) => withWireOccurrence(actual, "GET", route, slot, send);
      setAssurancePhase("other", "Rust");
      assert.deepEqual(await (await scoped("item-read")).json(), { id: "new-id", label: "sample" });
      setAssurancePhase("owner", "Rust");
      assert.deepEqual(await (await exchange()).json(), { id: "new-id", label: "sample" });
      assert.deepEqual(await (await scoped("other-read")).json(), { id: "new-id", label: "sample" });
      assert.deepEqual(await (await scoped("item-read")).json(), { id: "new-id" });
      await assert.rejects(scoped("item-read"), /bound more than once/);
      await assert.rejects(scoped("wrong-request", () => exchange(different)), /witnessed request/);
      await assert.rejects(scoped("missing-request", async () => {}), /did not issue/);
      await assert.rejects(scoped("two-requests", async () => {
        await exchange();
        await exchange();
      }), /witnessed request/);
    `,
      ],
      {
        env: {
          COMPAT_ASSURANCE_WIRE_MUTATION: path,
          COMPAT_ASSURANCE_EVENTS: undefined,
          COMPAT_ASSURANCE_DISCOVER_WIRE: undefined,
        },
      },
    );
    expect(result.code, result.stderr).toBe(0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test.each([
  ["drop-cookie", false],
  ["drop-http-only", false],
  ["drop-cookie", true],
])("a bound multi-session slot replays %s with ambiguity %s", async (operator, ambiguous) => {
  const directory = await mkdtemp(join(tmpdir(), "compat-multi-session-wire-"));
  try {
    const mutationPath = join(directory, "mutation.json");
    const eventsPath = join(directory, "events.jsonl");
    const mutation = {
      kind: "wire" as const,
      route: "/api/auth/sign-up/email",
      method: "POST",
      operator,
      pointer: ["<multi-session-cookie>"],
      scenario: "owner",
      occurrence: "alice-signup",
    };
    const id = wireMutationId(mutation);
    await writeJSON(mutationPath, { ...mutation, id });
    const result = await command(
      [
        "nub",
        "-e",
        `
          import assert from "node:assert/strict";
          import { setAssurancePhase } from "./support/assurance/evidence.ts";
          import { mutateTransport, withMultiSessionCookieOccurrence } from "./support/assurance/wire.ts";
          const url = new URL("http://localhost/api/auth/sign-up/email");
          const selected = "fixture_multi-credential=private-value; Path=/; HttpOnly";
          const ordinary = "fixture=ordinary; Path=/; HttpOnly";
          const exchange = (cookies = [selected, ordinary]) => {
            const headers = new Headers();
            for (const raw of cookies) headers.append("set-cookie", raw);
            return mutateTransport(new Request(url, { method: "POST" }), new Response(new Uint8Array([0xff, 0x00]), { headers }));
          };
          const scoped = (slot, send = exchange) => withMultiSessionCookieOccurrence(url, slot, send);
          const unchanged = [selected, ordinary];
          setAssurancePhase("owner", "TS");
          assert.deepEqual((await scoped("alice-signup")).headers.getSetCookie(), unchanged);
          setAssurancePhase("other", "Rust");
          assert.deepEqual((await scoped("alice-signup")).headers.getSetCookie(), unchanged);
          setAssurancePhase("owner", "Rust");
          assert.deepEqual((await exchange()).headers.getSetCookie(), unchanged);
          assert.deepEqual((await scoped("bob-signup")).headers.getSetCookie(), unchanged);
          const ambiguous = [selected, "fixture_multi-other=private-value; HttpOnly", ordinary];
          const replayCookies = process.env.COMPAT_SLOT_AMBIGUOUS ? ambiguous : unchanged;
          const response = await scoped("alice-signup", () => exchange(replayCookies));
          const expected = process.env.COMPAT_SLOT_AMBIGUOUS ? ambiguous : process.env.COMPAT_SLOT_OPERATOR === "drop-cookie" ? [ordinary] : [selected.replace("; HttpOnly", ""), ordinary];
          assert.deepEqual(response.headers.getSetCookie(), expected);
          assert.equal(response.headers.get("content-type"), null);
          assert.deepEqual([...new Uint8Array(await response.arrayBuffer())], [0xff, 0x00]);
        `,
      ],
      {
        env: {
          COMPAT_ASSURANCE_WIRE_MUTATION: mutationPath,
          COMPAT_ASSURANCE_DISCOVER_WIRE: "1",
          COMPAT_ASSURANCE_EVENTS: eventsPath,
          COMPAT_ASSURANCE_RUN_ID: "multi-session-slot",
          COMPAT_SLOT_OPERATOR: operator,
          COMPAT_SLOT_AMBIGUOUS: ambiguous ? "1" : undefined,
        },
      },
    );
    expect(result.code, result.stderr).toBe(0);
    const journal = await readFile(eventsPath, "utf8");
    expect(journal).not.toContain("fixture_multi-");
    expect(journal).not.toContain("private-value");
    const events = journal
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(events.filter(({ event }) => event === "wire-pending-cookie")).toEqual([]);
    expect(events.find(({ candidate }) => candidate?.id === id)).toMatchObject({
      event: "wire-candidate",
      candidate: { ...mutation, id },
    });
    expect(events.filter(({ event }) => event === "wire-receipt")).toEqual([
      {
        event: "wire-receipt",
        runId: "multi-session-slot",
        id,
        scenario: mutation.scenario,
        route: mutation.route,
        operator,
        pointer: mutation.pointer,
        changed: !ambiguous,
      },
    ]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
