import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import { registerHooks } from "node:module";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import type { FileCoverageData } from "istanbul-lib-coverage";

import type { AdapterCallbackInsertion } from "../../../reference-server/fixtures/adapter-callbacks.ts";
import { collectCliExit, setCliRunner } from "../../../reference-server/fixtures/cli-runner.ts";
import { serveFixture, setRequestScope } from "../../../reference-server/http.ts";
import {
  CACHE_ROOT,
  CLIENT_ROOT,
  digest,
  packageRoots,
  readJSON,
  upstreamPin,
  writeJSON,
} from "./common.ts";
import { compileControlFlowCoverage, observeChainNullable } from "./control-flow.ts";
import { CoverageScope } from "./coverage-scope.ts";
import { coverageSchema, type ScenarioCoverage } from "./evidence.ts";
import type { RuntimeInventory, RuntimeMutation } from "./inventory";
import { nodeRuntimeDigest } from "./reference-scope.ts";

const expectedNode = process.env.COMPAT_ASSURANCE_NODE_RUNTIME;
if (expectedNode && nodeRuntimeDigest() !== expectedNode) {
  throw new Error("Node runtime does not match the recorded shared reference scope");
}

const runId = process.env.COMPAT_ASSURANCE_RUN_ID;
const readyPath = process.env.COMPAT_ASSURANCE_BRIDGE_FILE;
const inventoryPath = process.env.COMPAT_ASSURANCE_INVENTORY;
const programReceipt = process.env.COMPAT_ASSURANCE_PROGRAM_COVERAGE;
const programToken = process.env.COMPAT_ASSURANCE_PROGRAM_TOKEN;
const vitestWorker = process.env.COMPAT_ASSURANCE_VITEST_WORKER === "1";
const clientWorker = process.env.COMPAT_ASSURANCE_CLIENT_WORKER === "1";
const mutationCountersOnly = process.env.COMPAT_ASSURANCE_MUTATION_COUNTERS_ONLY === "1";

if (
  !runId ||
  !inventoryPath ||
  (!readyPath && !clientWorker && !(programReceipt && programToken)) ||
  (clientWorker && (readyPath || programReceipt || programToken || vitestWorker)) ||
  (vitestWorker && (readyPath || !programReceipt || !programToken))
) {
  throw new Error("Coverage preload requires an owned run, inventory, and receipt path");
}
const ownedRunId = runId;

const inventory = (await readJSON(inventoryPath)) as RuntimeInventory;

if (
  inventory.version !== upstreamPin.version ||
  inventory.commit !== upstreamPin.commit ||
  !inventory.digest
) {
  throw new Error("Coverage preload received an unpinned inventory");
}

const instrumentCache = join(
  CACHE_ROOT,
  "instrumented",
  digest(
    JSON.stringify([
      inventory.digest,
      process.version,
      digest(readFileSync(new URL(import.meta.url))),
    ]),
  ),
);
mkdirSync(instrumentCache, { recursive: true, mode: 0o700 });

const referenceRoots = await packageRoots();
const roots = clientWorker
  ? [...referenceRoots, ...(await packageRoots(CLIENT_ROOT))]
  : referenceRoots;
const expected = new Map(inventory.sources.map((source) => [source.id, source]));
const controlProbes = Map.groupBy(inventory.controlProbes, ({ source }) => source);
if (inventory.controlProbes.some(({ probe }) => probe.kind === "chain-nullable")) {
  process.setSourceMapsEnabled(true);
}
const loaded = new Set<string>();
const mutationPath = process.env.COMPAT_ASSURANCE_SOURCE_MUTATION_PATH;
const mutation = mutationPath ? await loadMutation(mutationPath) : undefined;

async function loadMutation(path: string) {
  const variant = (await readJSON(path)) as RuntimeMutation;
  if (variant.inventoryDigest !== inventory.digest || !variant.mutation?.id) {
    throw new Error("Missing or stale source mutation manifest");
  }
  return variant.mutation;
}

const runtime = globalThis as typeof globalThis & {
  __compatCoverage?: Record<string, FileCoverageData>;
  __compatAdapterCallbackInsertions?: (path: string, text: string) => AdapterCallbackInsertion[];
};

const scope = new CoverageScope(vitestWorker);
let controlHits: Record<string, number> = Object.create(null);
let mutationHits = 0;
let mutationActive = !clientWorker;

function hitControlFlow(id: string) {
  if (!mutationCountersOnly && scope.accepts()) controlHits[id] = (controlHits[id] ?? 0) + 1;
}

Object.defineProperties(runtime, {
  __compatEnterControlFlow: { value: hitControlFlow },
  __compatObserveChainNullable: { value: observeChainNullable.bind(undefined, hitControlFlow) },
  __compatObserveNullable: {
    value: (entered: string, shortCircuited: string, value: unknown) => {
      hitControlFlow(value === null || value === undefined ? shortCircuited : entered);
      return value;
    },
  },
  __compatObserveCondition: {
    value: (truthy: string, falsy: string, value: unknown) => {
      hitControlFlow(value ? truthy : falsy);
      return value;
    },
  },
});

Object.defineProperty(runtime, "__compatApplySourceMutation", {
  value: () => {
    if (!mutationActive || !scope.accepts()) return false;
    mutationHits++;
    return true;
  },
});

// Keep the instrumented code identical. Source trials need only the scoped
// mutation hit, so their Istanbul counters do not need proxies or resets.
runtime.__compatCoverage = mutationCountersOnly
  ? {}
  : new Proxy<Record<string, FileCoverageData>>(
      {},
      {
        set(target, key, value: FileCoverageData) {
          value.s = scope.counters(value.s);
          value.f = scope.counters(value.f);
          for (const [id, arms] of Object.entries(value.b)) {
            value.b[id] = scope.counters(arms);
          }
          return Reflect.set(target, key, value);
        },
      },
    );

const sourceFilter = new RegExp(
  `^(?:${roots.map((root) => root.root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})/dist/.*\\.[cm]?js$`,
);

function instrumentSource(text: string, id: string, sourcePath: string, mutated: boolean): string {
  const probes = mutated ? [] : (controlProbes.get(id) ?? []);
  const insertions = runtime.__compatAdapterCallbackInsertions?.(sourcePath, text);
  const mapPath =
    insertions?.length || probes.some(({ probe }) => probe.kind === "chain-nullable")
      ? sourcePath
      : undefined;

  // Only transformed code is shared. Runs keep independent process state and receipts.
  // Source integrity and the exact mutated or pristine input determine the cache key.
  const path = join(
    instrumentCache,
    `${digest(JSON.stringify([id, digest(text), mapPath, insertions]))}.txt`,
  );
  try {
    const saved = readFileSync(path, "utf8");
    const checksum = saved.slice(0, 64);
    const output = saved.slice(65);
    if (saved.charAt(64) === "\n" && digest(output) === checksum) return output;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  const output = compileControlFlowCoverage(text, probes, id, sourcePath, insertions);
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  writeFileSync(temporary, `${digest(output)}\n${output}`, { mode: 0o600 });
  renameSync(temporary, path);
  return output;
}

registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context);
    if (!url.startsWith("file:")) return result;
    const path = fileURLToPath(url);
    if (!sourceFilter.test(path)) return result;
    const root = roots.find((root) => path.startsWith(root.root + "/"));

    if (!root) {
      throw new Error(`Unexpected oracle module: ${path}`);
    }

    const id = `npm:${root.name}/${relative(root.root, path).replaceAll("\\", "/")}`;
    const source = expected.get(id);
    const text = readFileSync(path, "utf8");

    if (!source || digest(text) !== source.sha256) {
      throw new Error(`Oracle source changed after inventory: ${id}`);
    }

    let contents = text;

    const mutated = mutation?.source === id;
    if (mutated) {
      if (
        source.sha256 !== mutation.sourceHash ||
        text.slice(mutation.start, mutation.end) !== mutation.original
      ) {
        throw new Error("Mutation source anchor changed");
      }
      // Initialization and reset execute the original source. Only requests
      // in the measured scenario can execute the mutation and record a hit.
      contents =
        text.slice(0, mutation.start) +
        `(globalThis.__compatApplySourceMutation() ? (${mutation.replacement}) : (${mutation.original}))` +
        text.slice(mutation.end);
    }

    contents = instrumentSource(contents, id, path, mutated);
    loaded.add(id);
    return { ...result, source: contents };
  },
});

const token = crypto.randomUUID();
let active: string | null = null;
let programHits: Record<string, number> = Object.create(null);

function clearCounters() {
  if (!mutationCountersOnly) {
    scope.reset(() => {
      for (const coverage of Object.values(runtime.__compatCoverage ?? {})) {
        for (const key of Object.keys(coverage.s)) {
          coverage.s[key] = 0;
        }
        for (const key of Object.keys(coverage.f)) {
          coverage.f[key] = 0;
        }
        for (const hits of Object.values(coverage.b)) {
          hits.fill(0);
        }
      }
    });
  }
  controlHits = Object.create(null);
  mutationHits = 0;
  programHits = Object.create(null);
}

function collectCoverageHits(sourceMutation: string | null) {
  const hits: Record<string, number> = { ...programHits };
  const add = (id: string, count: number) => {
    if (count > 0) hits[id] = (hits[id] ?? 0) + count;
  };
  for (const [id, count] of Object.entries(controlHits)) add(id, count);
  for (const [source, coverage] of Object.entries(runtime.__compatCoverage ?? {})) {
    // Both SDK phases share the module cache. A rewritten file's counter IDs
    // belong to the mutant, even when the reference phase runs the original expression.
    if (clientWorker && !sourceMutation && source === mutation?.source) continue;
    for (const [id, arms] of Object.entries(coverage.b)) {
      arms.forEach((count, arm) => add(`${source}#branch:${id}:${arm}`, count));
    }
    for (const [id, count] of Object.entries(coverage.f)) {
      add(`${source}#function:${id}`, count);
    }
  }
  return hits;
}

function snapshot(scenario: string, sourceMutation = mutation?.id ?? null): ScenarioCoverage {
  return {
    schemaVersion: 1,
    runId: ownedRunId,
    version: upstreamPin.version,
    inventoryDigest: inventory.digest,
    scenario,
    hits: mutationCountersOnly ? {} : collectCoverageHits(sourceMutation),
    loaded: [...loaded].sort(),
    mutation: sourceMutation,
    mutationHits,
    ...(mutationCountersOnly && { mutationCountersOnly: true }),
  };
}

if (clientWorker) {
  Object.defineProperty(runtime, "__compatRunClientScenario", {
    value: async <T>(
      role: "TS" | "Rust",
      scenario: string,
      work: () => Promise<T>,
      observe: (coverage: ScenarioCoverage) => void,
    ) => {
      if (scope.active !== null) throw new Error("Overlapping SDK scenario coverage");
      scope.active = crypto.randomUUID();
      mutationActive = role === "Rust";
      clearCounters();
      try {
        return await scope.run(work);
      } finally {
        const coverage = snapshot(scenario, mutationActive ? (mutation?.id ?? null) : null);
        scope.active = null;
        mutationActive = false;
        observe(coverage);
      }
    },
  });
} else if (programReceipt && programToken) {
  const finish = () => {
    writeFileSync(programReceipt, JSON.stringify(snapshot(programToken)), {
      flag: "wx",
      mode: 0o600,
    });
  };
  if (vitestWorker) {
    Object.defineProperty(runtime, "__compatBeginVitest", {
      value: () => {
        if (scope.active !== null) throw new Error("Overlapping Vitest worker coverage");
        scope.active = programToken;
        clearCounters();
      },
    });
    Object.defineProperty(runtime, "__compatFinishVitest", {
      value: () => {
        if (scope.active !== programToken)
          throw new Error("Vitest worker coverage was not started");
        finish();
        scope.active = null;
      },
    });
  } else {
    scope.active = programToken;
    Object.defineProperty(runtime, "__compatRunProgram", {
      value: (work: () => Promise<unknown>) => scope.run(work),
    });
    process.once("exit", finish);
  }
} else if (readyPath) {
  await startBridge(readyPath);
}

async function startBridge(path: string) {
  const execute = promisify(execFile);
  setCliRunner(async (args, options) => {
    if (!scope.accepts()) return collectCliExit(execute(process.execPath, args, options));
    const receiptToken = crypto.randomUUID();
    const probe = options.vitestReceiptDirectory;
    // Keep assurance metadata out of the project whose files the CLI fixture observes.
    const receiptPath = join(probe ?? dirname(path), `coverage-${receiptToken}.json`);
    const preload = `--import=${fileURLToPath(import.meta.url)}`;
    const command = probe
      ? [...args, `--execArgv=${preload}`]
      : [preload, fileURLToPath(new URL("./cli-program.ts", import.meta.url)), ...args];
    try {
      const result = await collectCliExit(
        execute(process.execPath, command, {
          ...options,
          timeout: 25_000,
          env: {
            ...options.env,
            COMPAT_ASSURANCE_RUN_ID: runId,
            COMPAT_ASSURANCE_INVENTORY: inventoryPath,
            COMPAT_ASSURANCE_SOURCE_MUTATION_PATH: mutationPath,
            COMPAT_ASSURANCE_MUTATION_COUNTERS_ONLY: mutationCountersOnly ? "1" : undefined,
            COMPAT_ASSURANCE_PROGRAM_COVERAGE: receiptPath,
            COMPAT_ASSURANCE_PROGRAM_TOKEN: receiptToken,
            COMPAT_ASSURANCE_VITEST_WORKER: probe ? "1" : undefined,
          },
        }),
      );
      const observation = coverageSchema.parse(await readJSON(receiptPath));
      if (
        observation.runId !== runId ||
        observation.version !== upstreamPin.version ||
        observation.inventoryDigest !== inventory.digest ||
        observation.scenario !== receiptToken ||
        observation.mutation !== (mutation?.id ?? null) ||
        Boolean(observation.mutationCountersOnly) !== mutationCountersOnly ||
        !observation.loaded.length ||
        observation.loaded.some((id) => !expected.has(id))
      ) {
        throw new Error("Subprocess coverage has mismatched provenance");
      }
      if (scope.accepts()) {
        for (const source of observation.loaded) loaded.add(source);
        for (const [id, count] of Object.entries(observation.hits)) {
          programHits[id] = (programHits[id] ?? 0) + count;
        }
        mutationHits += observation.mutationHits;
      }
      return result;
    } finally {
      if (!probe) await rm(receiptPath, { force: true });
    }
  });

  const bridge = await serveFixture({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      if (request.headers.get("authorization") !== `Bearer ${token}`) {
        return new Response(null, { status: 403 });
      }

      if (request.method !== "POST") {
        return new Response(null, { status: 405 });
      }

      const body: unknown = await request.json();

      if (
        !body ||
        typeof body !== "object" ||
        !("scenario" in body) ||
        typeof body.scenario !== "string"
      ) {
        return new Response(null, { status: 400 });
      }

      const operation = new URL(request.url).pathname;

      if (operation === "/begin") {
        if (active !== null) {
          return Response.json({ error: "overlapping scenario coverage" }, { status: 409 });
        }

        active = body.scenario;
        scope.active = crypto.randomUUID();
        clearCounters();
        return Response.json({ runId, scenario: active });
      }

      if (operation !== "/end" || active !== body.scenario) {
        return new Response(null, { status: 409 });
      }

      const response = snapshot(active);
      active = null;
      scope.active = null;
      return Response.json(response);
    },
  });

  // AsyncLocalStorage keeps the originating window on work that outlives its request.
  setRequestScope((handler) => scope.run(handler));

  await writeJSON(path, {
    runId,
    inventoryDigest: inventory.digest,
    url: bridge.url.origin,
    token,
  });

  process.on("exit", () => bridge.stop(true));
}
