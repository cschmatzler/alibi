import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";

import { createInstrumenter } from "istanbul-lib-instrument";
import { expect, test } from "vitest";

import { command, digest } from "../support/assurance/common";
import {
  compileControlFlowCoverage,
  instrumentControlFlow,
  observeChainNullable,
} from "../support/assurance/control-flow";
import { runtimeEvidence, type Source } from "../support/assurance/inventory";

function evidence(text: string) {
  const source: Source = {
    id: "npm:synthetic/dist/member.mjs",
    package: "synthetic",
    path: "dist/member.mjs",
    origin: "published",
    sha256: digest(text),
  };
  const { surfaces } = runtimeEvidence(source, text);
  const probes = surfaces.flatMap(({ id, controlProbe }) =>
    controlProbe ? [{ id, probe: controlProbe }] : [],
  );
  return { source, surfaces, probes };
}

test("later static member checks distinguish short circuits, earlier skips and throws", () => {
  const text = `
    function read(input) { "use strict"; return input?.a.required?.b?.answer; }
    globalThis.read = read;
  `;
  const { source, surfaces, probes } = evidence(text);
  const chain = probes.filter(({ probe }) => probe.kind === "chain-nullable");
  const decisions = ["input?.a", "input?.a.required?.b", "input?.a.required?.b?.answer"];
  expect(chain).toHaveLength(3);
  const ids = decisions.map((expression) => {
    const start = text.indexOf(expression);
    return `${source.id}#unmeasured-control-flow:${start}:${start + expression.length}:OptionalMemberExpression`;
  });
  expect(new Set(chain.map(({ id }) => id))).toEqual(new Set(ids));
  for (const id of ids) {
    expect(surfaces.some((surface) => surface.id === `${id}#continued`)).toBe(true);
    expect(surfaces.some((surface) => surface.id === `${id}#short-circuited`)).toBe(true);
  }

  const hits: string[] = [];
  const original = { read: undefined as unknown as (input: unknown) => unknown };
  const trial = {
    ...original,
    __compatObserveChainNullable: observeChainNullable.bind(undefined, (id) => hits.push(id)),
  };
  runInNewContext(text, original);
  const transformed = instrumentControlFlow(text, probes);
  runInNewContext(transformed, trial);

  const first = ids[0]!;
  const second = ids[1]!;
  const third = ids[2]!;
  expect(trial.read(null)).toBeUndefined();
  expect(hits.splice(0)).toEqual([`${first}#short-circuited`]);
  expect(trial.read({ a: { required: undefined } })).toBeUndefined();
  expect(hits.splice(0)).toEqual([`${first}#continued`, `${second}#short-circuited`]);
  expect(trial.read({ a: { required: { b: null } } })).toBeUndefined();
  expect(hits.splice(0)).toEqual([
    `${first}#continued`,
    `${second}#continued`,
    `${third}#short-circuited`,
  ]);

  const sentinel = new Error("synthetic getter failure");
  let reads = 0;
  let proxy: object;
  const input = {
    get a() {
      expect(this).toBe(proxy);
      reads++;
      expect(trial.read(null)).toBeUndefined();
      return { required: { b: { answer: 42 } } };
    },
  };
  proxy = new Proxy(input, {
    get(target, key, receiver) {
      expect(receiver).toBe(proxy);
      return Reflect.get(target, key, receiver);
    },
  });
  expect(trial.read(proxy)).toBe(42);
  expect(reads).toBe(1);
  expect(hits.splice(0)).toEqual([
    `${first}#continued`,
    `${first}#short-circuited`,
    `${second}#continued`,
    `${third}#continued`,
  ]);
  let thrown: unknown;
  try {
    trial.read({
      get a() {
        throw sentinel;
      },
    });
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBe(sentinel);
  expect(hits.splice(0)).toEqual([`${first}#continued`]);

  const message = (read: typeof trial.read) => {
    try {
      read({ a: null });
    } catch (error) {
      return (error as Error).message;
    }
  };
  expect(message(trial.read)).toBe(message(original.read));
  expect(hits).toEqual([`${first}#continued`]);

  const shape = (code: string) => {
    const instrumenter = createInstrumenter({ esModules: true, compact: true });
    instrumenter.instrumentSync(code, source.id);
    const { branchMap, fnMap } = instrumenter.lastFileCoverage();
    return {
      branches: Object.entries(branchMap).map(([id, value]) => [
        id,
        value.type,
        value.loc.start.line,
        value.locations.map(({ start }) => start.line),
      ]),
      functions: Object.entries(fnMap).map(([id, value]) => [id, value.name, value.loc.start.line]),
    };
  };
  expect(shape(transformed)).toEqual(shape(text));
});

test("later checks stay unresolved for native diagnostics and reference consumers outside the allowlist", () => {
  const text = `
    function read(root, key) {
      const [x] = root?.a?.value;
      root?.a?.method();
      root?.[key]?.value;
      return [x, (root?.a)?.value, delete root?.a?.value];
    }
  `;
  const { probes, surfaces } = evidence(text);
  expect(probes.some(({ probe }) => probe.kind === "chain-nullable")).toBe(false);
  for (const expression of [
    "root?.a?.value",
    "root?.a?.method",
    "root?.[key]?.value",
    "(root?.a)?.value",
  ]) {
    const decisions = surfaces.filter(
      ({ kind, start, end }) =>
        kind === "unmeasured-control-flow" && text.slice(start, end) === expression,
    );
    expect(decisions.length).toBeGreaterThan(0);
    for (const decision of decisions) {
      expect(decision.controlProbe).toBeUndefined();
      expect(surfaces.some(({ id }) => id === `${decision.id}#continued`)).toBe(false);
      expect(surfaces.some(({ id }) => id === `${decision.id}#short-circuited`)).toBe(false);
    }
  }
});

test("the composed source map keeps native stack locations through Istanbul", async () => {
  const text = `
function read(input) {
  "use strict";
  if (input === false) return;
  return input?.a.required?.value;
}
try {
  read({ a: null });
} catch (error) {
  console.log(JSON.stringify([error.name, error.message, error.stack.split("\\n").slice(1, 3)]));
}
`;
  const { source, probes } = evidence(text);
  expect(probes.filter(({ probe }) => probe.kind === "chain-nullable")).toHaveLength(2);
  const dir = await mkdtemp(join(tmpdir(), "alibi-optional-member-"));
  try {
    const path = join(dir, "synthetic.mjs");
    const preload = join(dir, "hook.mjs");
    await writeFile(
      preload,
      "globalThis.__compatEnterControlFlow=()=>{};globalThis.__compatObserveChainNullable=(_frame,_a,_b,value)=>value;",
    );
    async function diagnostic(code: string) {
      await writeFile(path, code);
      const {
        stdout,
        stderr,
        code: status,
      } = await command([process.execPath, "--enable-source-maps", "--import", preload, path], {
        cwd: dir,
      });
      expect(status, stderr).toBe(0);
      const [name, message, frames] = JSON.parse(stdout) as [string, string, string[]];
      // Node labels a mapped top-level ESM frame <anonymous> and prints
      // native ESM locations as file URLs. Compare the author locations.
      return [
        name,
        message,
        ...frames.map((frame) =>
          frame.replace("file://", "").replace(/at <anonymous> \((.*)\)$/, "at $1"),
        ),
      ];
    }
    const original = await diagnostic(text);
    expect(original[0]).toBe("TypeError");
    expect(await diagnostic(compileControlFlowCoverage(text, probes, source.id, path))).toEqual(
      original,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
