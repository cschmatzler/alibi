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

test("computed members evaluate keys and getters once, preserve receivers, and isolate reentry", () => {
  const text = `
    function read(input, key) { return input?.record?.[key.read()]?.value; }
    globalThis.read = read;
  `;
  const { source, surfaces, probes } = evidence(text);
  const expressions = [
    "input?.record",
    "input?.record?.[key.read()]",
    "input?.record?.[key.read()]?.value",
  ];
  const start = text.indexOf(expressions[0]!);
  const ids = expressions.map(
    (expression) =>
      `${source.id}#unmeasured-control-flow:${start}:${start + expression.length}:OptionalMemberExpression`,
  );
  expect(new Set(probes.map(({ id }) => id))).toEqual(new Set(ids));
  for (const id of ids) {
    expect(surfaces.find((surface) => surface.id === id)?.controlProbe?.kind).toBe(
      "chain-nullable",
    );
    for (const arm of ["continued", "short-circuited"]) {
      expect(surfaces.find((surface) => surface.id === `${id}#${arm}`)?.line).toBe(2);
    }
  }
  const events: string[] = [];
  const trial = {
    read: undefined as unknown as (input: unknown, key: unknown) => unknown,
    __compatObserveChainNullable: observeChainNullable.bind(undefined, (id) => {
      const [decision, arm] = id.split(/#(?=[^#]*$)/);
      events.push(`${ids.indexOf(decision!)} ${arm}`);
    }),
  };
  runInNewContext(instrumentControlFlow(text, probes), trial);

  const member = Symbol("member");
  const propertyKey = {
    [Symbol.toPrimitive](hint: string) {
      expect(this).toBe(propertyKey);
      expect(hint).toBe("string");
      events.push("coerce key");
      expect(trial.read(null, key)).toBeUndefined();
      return member;
    },
  };
  const key = {
    read() {
      expect(this).toBe(key);
      events.push("read key");
      return propertyKey;
    },
  };
  expect(trial.read({ record: null }, key)).toBeUndefined();
  expect(events.splice(0)).toEqual(["0 continued", "1 short-circuited"]);
  const sentinel = new Error("computed getter failure");
  const record = {
    get [member]() {
      expect(this).toBe(record);
      events.push("get member");
      throw sentinel;
    },
  };
  expect(() => trial.read({ record }, key)).toThrow(sentinel);
  const prefix = ["0 continued", "1 continued", "read key", "coerce key", "0 short-circuited"];
  expect(events.splice(0)).toEqual([...prefix, "get member"]);
  expect(trial.read({ record: { [member]: null } }, key)).toBeUndefined();
  expect(events.splice(0)).toEqual([...prefix, "2 short-circuited"]);
  expect(trial.read({ record: { [member]: { value: 42 } } }, key)).toBe(42);
  expect(events).toEqual([...prefix, "2 continued"]);
});

test("value-only member chains can be measured in templates, object spreads and nested call arguments", () => {
  const text = [
    "function read(input) {",
    "  const label = `name: ${input?.profile?.name}`;",
    "  const fields = { ...input?.profile?.fields };",
    "  return ((value) => () => [label, fields, value])(input.nested?.meta?.data)();",
    "}",
    "globalThis.read = read;",
  ].join("\n");
  const { probes } = evidence(text);
  expect(probes).toHaveLength(6);
  expect(probes.every(({ probe }) => probe.kind === "chain-nullable")).toBe(true);
  const context = {
    read: undefined as unknown as (input: unknown) => unknown,
    __compatObserveChainNullable: observeChainNullable.bind(undefined, () => {}),
  };
  runInNewContext(instrumentControlFlow(text, probes), context);
  expect(context.read({})).toEqual(["name: undefined", {}, undefined]);
  expect(
    context.read({
      profile: { name: "test", fields: { key: 1 } },
      nested: { meta: { data: 2 } },
    }),
  ).toEqual(["name: test", { key: 1 }, 2]);
});

test("later checks stay unresolved for native diagnostics and reference consumers outside the allowlist", () => {
  const text = `
    function read(root, key) {
      const [x] = root?.a?.value;
      root?.a?.method();
      root?.[key]?.call();
      return [x, (root?.a)?.value, delete root?.a?.value];
    }
  `;
  const { probes, surfaces } = evidence(text);
  expect(probes.some(({ probe }) => probe.kind === "chain-nullable")).toBe(false);
  for (const expression of [
    "root?.a?.value",
    "root?.a?.method",
    "root?.[key]?.call",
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

test("the composed source map keeps computed-member error locations through Istanbul", async () => {
  const text = `
function read(input) {
  "use strict";
  if (input === false) return;
  return input?.a["required"]?.value;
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
