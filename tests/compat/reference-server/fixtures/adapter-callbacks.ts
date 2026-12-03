import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import manifest from "../../fixtures/adapter-factory-callbacks.json" with { type: "json" };

type Callback = [
  key: string,
  sourceStart: number,
  sourceEnd: number,
  line: number,
  sourceHash: string,
  runtimeStart: number,
  runtimeEnd: number,
  runtimeHash: string,
  bindingHash: string | null,
];
type Factory = { factory: string; object: [number, number]; cases: Callback[] };

const modules = manifest.modules as (Omit<(typeof manifest.modules)[number], "groups"> & {
  groups: Factory[];
})[];
const byFile = new Map(modules.map((module) => [module.runtimePath, module]));
const factories = new Map(
  modules.flatMap(({ groups }) => groups.map((group) => [group.factory, group] as const)),
);
const input = "create - should use generateId if provided";
const normal = factories.get("getNormalTestSuiteTests")!.cases;
const runtimeIdentities = new Map(
  modules.flatMap(({ runtimePath, groups }) =>
    groups.flatMap(({ cases }) =>
      cases.map(
        (entry) => [entry, JSON.stringify([runtimePath, entry[5], entry[6], entry[7]])] as const,
      ),
    ),
  ),
);
const otherRows = normal.filter(([key]) => key !== input);
const roster = [
  ["normal", [...factories.get("normalTestSuite")!.cases, ...normal]],
  ["joins", [...factories.get("joinsTestSuite")!.cases, ...otherRows]],
  ["number-id", [...factories.get("numberIdTestSuite")!.cases, ...otherRows]],
  ["uuid", [...factories.get("uuidTestSuite")!.cases, ...otherRows]],
  ["auth-flow", factories.get("authFlowTestSuite")!.cases],
] as const;

const hash = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const rowKey = (suite: string, key: string) => JSON.stringify([suite, key]);
const expected = new Map(
  roster.flatMap(([suite, rows]) =>
    rows.map((row) => [rowKey(suite, row[0]), runtimeIdentities.get(row)!] as const),
  ),
);

if (expected.size !== 448)
  throw new Error("Pinned adapter roster does not contain 448 unique rows");

export const adapterCallbackReceipt = JSON.stringify([...expected]);
export const adapterCallbackScenario =
  "five published adapter suites and Date identity comparisons pass against native memory operations";
export const adapterCallbackScenarioFile =
  "tests/plugins/test-utils/adapter-bundled-memory.test.ts";
export const adapterCallbackSources = { ...manifest, modules };

export const adapterCallbackCases = modules.flatMap(({ sourcePath, sourceSha256, groups }) =>
  groups.flatMap(({ factory, cases }) =>
    cases.map(([key, start, end, line, snippetHash, , , , bindingHash]) => {
      const name = `${factory} > ${key}`;
      const source = `git:${sourcePath}`;
      return {
        id: `${source}#upstream-test:${start}:${end}:${name}`,
        source,
        sourceSha256,
        name,
        start,
        end,
        line,
        snippetHash,
        bindingHash,
      };
    }),
  ),
);

type Task = {
  id: string;
  mode: string;
  result?: { state: string; pending?: boolean; retryCount?: number; repeatCount?: number };
};

export function verifyAdapterCallbackRows(
  rows: readonly {
    suite: string;
    key: string;
    runtimeHash?: string;
    assertions: number;
    task: Task;
  }[],
) {
  const seen = new Map<string, string>();
  const taskIds = new Set<string>();
  for (const { suite, key, runtimeHash, assertions, task } of rows) {
    const id = rowKey(suite, key);
    if (!runtimeHash || expected.get(id) !== runtimeHash) {
      throw new Error(`Wrong adapter callback identity: ${suite} > ${key}`);
    }
    if (seen.has(id) || taskIds.has(task.id))
      throw new Error(`Duplicate adapter callback row: ${id}`);
    if (
      task.mode !== "run" ||
      task.result?.state !== "pass" ||
      task.result.pending ||
      task.result.retryCount ||
      task.result.repeatCount ||
      !Number.isInteger(assertions) ||
      assertions < 1
    ) {
      throw new Error(`Adapter callback row did not pass with assertions: ${id}`);
    }
    seen.set(id, runtimeHash);
    taskIds.add(task.id);
  }
  if (seen.size !== expected.size) {
    const missing = [...expected.keys()].filter((id) => !seen.has(id));
    throw new Error(`Missing adapter callback rows: ${missing.length}, first ${missing[0]}`);
  }
  return JSON.stringify([...expected.keys()].map((id) => [id, seen.get(id)]));
}

const runnerPath = "dist/adapter/create-test-suite.mjs";
const runnerFiles = new Map(Object.entries(manifest.runnerFiles));
const manifestHashes = new Map([
  ...runnerFiles,
  ...modules.map((module) => [module.runtimePath, module.runtimeSha256] as const),
]);
const dependencyFiles = new Map(Object.entries(manifest.dependencyFiles));

function anchorOffset(text: string, anchor: string) {
  if (text.split(anchor).length !== 2) throw new Error("Pinned adapter runner anchor changed");
  return text.indexOf(anchor);
}

export type AdapterCallbackInsertion = { offset: number; text: string };

/** Observe the already-created functions and the original Vitest tasks. */
export function installAdapterCallbackObserver(getAssertionCount: () => number) {
  const nodeModules = new URL("../node_modules/", import.meta.url);
  const pkg = "@better-auth/test-utils";
  const packageRoot = realpathSync(new URL(pkg, nodeModules));
  const relativeFile = (url: string) =>
    url.startsWith("file:") ? relative(packageRoot, fileURLToPath(url)) : "";
  const identities = new WeakMap<object, string>();
  const rows: Parameters<typeof verifyAdapterCallbackRows>[0][number][] = [];
  const loaded = new Set<string>();
  const resolved = new Set<string>();

  function observeSource(path: string, text: string): AdapterCallbackInsertion[] {
    const file = relative(packageRoot, path);
    const sha = manifestHashes.get(file);
    if (!sha) return [];
    if (hash(text) !== sha) throw new Error(`Wrong published adapter file hash: ${file}`);
    loaded.add(file);
    if (file === runnerPath) {
      const callback = "async ({ onTestFailed, skip";
      const completed = "await testFn({ skip });\n\t\t\t\t\tawait onFinish(testName);";
      return [
        { offset: anchorOffset(text, callback) + callback.length, text: ", task" },
        {
          offset: anchorOffset(text, completed) + completed.length,
          text: "globalThis.__compatObserveAdapterCase(suiteName,testName,testFn,task);",
        },
      ];
    }
    const module = byFile.get(file);
    if (!module) return [];
    for (const { cases } of module.groups) {
      for (const [key, , , , , start, end, digest] of cases) {
        if (hash(text.slice(start, end)) !== digest)
          throw new Error(`Wrong callback bytes: ${key}`);
      }
    }
    return module.groups.flatMap(({ factory, object: [start, end] }) => [
      {
        offset: start,
        text: `globalThis.__compatIdentifyAdapterCases(${JSON.stringify(factory)},`,
      },
      { offset: end, text: ")" },
    ]);
  }

  Object.defineProperties(globalThis, {
    __compatIdentifyAdapterCases: {
      value(factory: string, cases: Record<string, unknown>) {
        const definition = factories.get(factory);
        if (!definition) throw new Error(`Unknown adapter factory: ${factory}`);
        for (const definitionCase of definition.cases) {
          const [key] = definitionCase;
          const entry = cases[key];
          const callback =
            typeof entry === "function" ? entry : (entry as { test?: unknown })?.test;
          if (typeof callback !== "function" || identities.has(callback)) {
            throw new Error(`Ambiguous runtime callback: ${factory} > ${key}`);
          }
          identities.set(callback, runtimeIdentities.get(definitionCase)!);
        }
        // Keep the original callback references, property order, and descriptors.
        return cases;
      },
    },
    __compatObserveAdapterCase: {
      value(suite: string, key: string, callback: object, task: Task) {
        rows.push({
          suite,
          key,
          runtimeHash: identities.get(callback),
          assertions: getAssertionCount(),
          task,
        });
      },
    },
    __compatAdapterCallbackInsertions: { value: observeSource },
  });

  // The assurance coverage loader calls transform before adding counters.
  // The stock native-memory subprocess uses this load hook instead.
  const instrumented = "__compatBeginVitest" in globalThis;
  const hook = registerHooks({
    resolve(specifier, context, next) {
      const result = next(specifier, context);
      const parent = relativeFile(context.parentURL ?? "");
      const relevant =
        byFile.get(parent)?.imports.includes(specifier) ||
        (runnerFiles.has(parent) && (specifier.startsWith("./") || specifier === "vitest"));
      if (!relevant && specifier !== "@better-auth/test-utils/adapter") return result;
      let target: string;
      if (specifier === "@better-auth/test-utils/adapter")
        target = join(packageRoot, "dist/adapter.mjs");
      else if (specifier.startsWith("."))
        target = resolve(dirname(join(packageRoot, parent)), specifier);
      else {
        const dependency = dependencyFiles.get(specifier);
        if (!dependency) throw new Error(`Unpinned adapter import: ${specifier}`);
        target = realpathSync(new URL(dependency[0]!, nodeModules));
        if (hash(readFileSync(target)) !== dependency[1]) {
          throw new Error(`Wrong adapter import hash: ${specifier}`);
        }
      }
      if (!result.url.startsWith("file:") || fileURLToPath(result.url) !== target) {
        throw new Error(`Wrong resolved adapter import: ${specifier} from ${parent}`);
      }
      resolved.add(JSON.stringify([parent, specifier]));
      return result;
    },
    load(url, context, next) {
      const result = next(url, context);
      if (instrumented || !manifestHashes.has(relativeFile(url))) return result;
      if (typeof result.source !== "string" && !(result.source instanceof Uint8Array)) {
        throw new Error("Missing adapter module bytes from Node loader");
      }
      let source = Buffer.from(result.source).toString();
      const insertions = observeSource(fileURLToPath(url), source);
      for (const { offset, text } of insertions.sort((left, right) => right.offset - left.offset)) {
        source = source.slice(0, offset) + text + source.slice(offset);
      }
      return { ...result, source };
    },
  });
  return () => {
    hook.deregister();
    if (
      loaded.size !== manifestHashes.size ||
      modules.some(({ runtimePath, imports }) =>
        imports.some((specifier) => !resolved.has(JSON.stringify([runtimePath, specifier]))),
      )
    )
      throw new Error("Pinned adapter executable or import was not observed");
    return verifyAdapterCallbackRows(rows);
  };
}
