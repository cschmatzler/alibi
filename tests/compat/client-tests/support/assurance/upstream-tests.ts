import { posix } from "node:path";

import { parse } from "@babel/parser";
import type { ArrowFunctionExpression, CallExpression } from "@babel/types";
import type { createAuthClient } from "better-auth/client";
import { transform } from "esbuild";
import type { expect } from "vitest";

import { digest } from "./common";
import { PinnedTestReplayError, recordPinnedTest } from "./evidence";
import { readPinnedSourceFile } from "./source";

type TestBindings = {
  client: ReturnType<typeof createAuthClient>;
  expect: typeof expect;
};

const pinnedModules = new Map<
  string,
  Promise<{ text: string; statements: ReturnType<typeof parse>["program"]["body"] }>
>();

function pinnedModule(path: string, sha256: string) {
  const key = JSON.stringify([path, sha256]);
  const cached = pinnedModules.get(key);
  if (cached) return cached;

  const loaded = readPinnedSourceFile(path, sha256).then((text) => ({
    text,
    statements: parse(text, { sourceType: "module", plugins: ["typescript"] }).program.body,
  }));
  pinnedModules.set(key, loaded);
  return loaded;
}

function proofFor(
  path: string,
  sourceSha256: string,
  text: string,
  name: string,
  entry: { start?: number | null; end?: number | null },
) {
  const { start, end } = entry;
  if (start == null || end == null) throw new Error(`Missing pinned test offsets: ${name}`);
  return {
    id: `git:${path}#upstream-test:${start}:${end}:${name}`,
    sourceSha256,
    snippetSha256: digest(text.slice(start, end)),
  };
}

/** This bridge accepts a literal suite with only the default client's setup.
 * The body of each upstream test executes unchanged against the supplied client.
 */
export async function pinnedClientTests(path: string, sha256: string) {
  const { text, statements } = await pinnedModule(path, sha256);
  const testInstance = "packages/better-auth/src/test-utils/test-instance";
  const unsupported = (part: string): never => {
    throw new Error(`Unsupported upstream client test ${part} in ${path}`);
  };
  const imports = new Set<string>();
  const executable = statements.filter((statement) => {
    if (statement.type !== "ImportDeclaration") return true;
    for (const specifier of statement.specifiers) {
      if (
        specifier.type !== "ImportSpecifier" ||
        specifier.imported.type !== "Identifier" ||
        specifier.imported.name !== specifier.local.name
      ) {
        return unsupported("import");
      }
      const { name } = specifier.local;
      if (
        (statement.source.value === "vitest" && ["describe", "expect", "it"].includes(name)) ||
        (statement.source.value.startsWith(".") &&
          posix.normalize(posix.join(posix.dirname(path), statement.source.value)) ===
            testInstance &&
          name === "getTestInstance")
      ) {
        imports.add(name);
      } else {
        return unsupported("import");
      }
    }
    return false;
  });
  if (imports.size !== 4 || executable.length !== 1) return unsupported("module");
  const [entry] = executable;
  if (entry?.type !== "ExpressionStatement" || entry.expression.type !== "CallExpression") {
    return unsupported("suite declaration");
  }
  const { callee, arguments: args } = entry.expression;
  const [suiteName, suite] = args;
  if (
    callee.type !== "Identifier" ||
    callee.name !== "describe" ||
    args.length !== 2 ||
    suiteName?.type !== "StringLiteral" ||
    suite?.type !== "ArrowFunctionExpression" ||
    suite.body.type !== "BlockStatement" ||
    suite.params.length ||
    !suite.async
  ) {
    return unsupported("suite arguments");
  }
  const [setup, ...cases] = suite.body.body;
  if (
    setup?.type !== "VariableDeclaration" ||
    setup.kind !== "const" ||
    setup.declarations.length !== 1
  ) {
    return unsupported("client setup");
  }
  const [declaration] = setup.declarations;
  if (
    declaration?.id.type !== "ObjectPattern" ||
    declaration.id.properties.length !== 1 ||
    declaration.init?.type !== "AwaitExpression" ||
    declaration.init.argument.type !== "CallExpression" ||
    declaration.init.argument.callee.type !== "Identifier" ||
    declaration.init.argument.callee.name !== "getTestInstance" ||
    declaration.init.argument.arguments.length !== 0
  ) {
    return unsupported("client setup arguments");
  }
  const [binding] = declaration.id.properties;
  if (
    binding?.type !== "ObjectProperty" ||
    !binding.shorthand ||
    binding.value.type !== "Identifier" ||
    binding.value.name !== "client"
  ) {
    return unsupported("client binding");
  }
  const titles = new Set<string>();
  return cases.map((statement) => {
    if (
      statement.type !== "ExpressionStatement" ||
      statement.expression.type !== "CallExpression"
    ) {
      return unsupported("case declaration");
    }
    const { callee, arguments: args } = statement.expression;
    const [title, body] = args;
    if (
      callee.type !== "Identifier" ||
      callee.name !== "it" ||
      args.length !== 2 ||
      title?.type !== "StringLiteral" ||
      body?.type !== "ArrowFunctionExpression" ||
      !body.async ||
      body.params.length ||
      body.start == null ||
      body.end == null ||
      titles.has(title.value)
    ) {
      return unsupported("case arguments");
    }
    titles.add(title.value);
    // The pinned source archive was authenticated before this code was read.
    const invoke = new Function(
      "client",
      "expect",
      `"use strict"; return (${text.slice(body.start, body.end)})();`,
    ) as (client: TestBindings["client"], assertions: TestBindings["expect"]) => Promise<void>;
    const name = `${suiteName.value} > ${title.value}`;
    const proof = proofFor(path, sha256, text, name, statement.expression);
    return {
      name,
      async run({ client, expect }: TestBindings) {
        await invoke(client, expect);
        recordPinnedTest(proof);
      },
    };
  });
}

/** Reuse named case bodies from suites whose setup is supplied by a paired fixture.
 * The case callback stays byte-for-byte identical apart from TypeScript erasure.
 * The caller supplies the same fixture inputs and bindings the original case uses.
 * Omit titles to select an entire suite containing only direct, literal cases.
 */
export async function selectedPinnedTests<Bindings extends Record<string, unknown>>(
  path: string,
  sha256: string,
  suiteName: string | readonly string[],
  titles?: readonly string[],
  options?: { tmpdirFixture: true },
) {
  const { text, statements } = await pinnedModule(path, sha256);
  const segments = typeof suiteName === "string" ? [suiteName] : suiteName;
  const qualifiedName = segments.join(" > ");
  let suite: readonly (typeof statements)[number][] = statements;
  for (const name of segments) {
    const matches = suite.flatMap((statement) => {
      if (
        statement.type !== "ExpressionStatement" ||
        statement.expression.type !== "CallExpression"
      ) {
        return [];
      }
      const { callee, arguments: args } = statement.expression;
      const [title, body] = args;
      return callee.type === "Identifier" &&
        callee.name === "describe" &&
        args.length === 2 &&
        title?.type === "StringLiteral" &&
        title.value === name &&
        body?.type === "ArrowFunctionExpression" &&
        body.body.type === "BlockStatement"
        ? [body.body.body]
        : [];
    });
    const [match] = matches;
    if (!match || matches.length !== 1) {
      throw new Error(`Expected one pinned suite: ${path} > ${qualifiedName}`);
    }
    suite = match;
  }
  const tmpdirFixture = options?.tmpdirFixture === true;
  const helper = tmpdirFixture
    ? suite.find(
        (statement) =>
          statement.type === "FunctionDeclaration" && statement.id?.name === "writeTree",
      )
    : undefined;
  if (tmpdirFixture && (helper?.start == null || helper.end == null)) {
    throw new Error(`Missing pinned writeTree helper: ${path} > ${qualifiedName}`);
  }
  const packageJson = tmpdirFixture
    ? suite.find(
        (statement) =>
          statement.type === "VariableDeclaration" &&
          statement.kind === "const" &&
          statement.declarations.length === 1 &&
          statement.declarations[0]?.id.type === "Identifier" &&
          statement.declarations[0].id.name === "sveltekitPackageJson",
      )
    : undefined;
  const setup = [helper, packageJson]
    .map((statement) => (statement ? text.slice(statement.start!, statement.end!) : ""))
    .join("\n");
  const byTitle = Map.groupBy(
    suite.flatMap((statement) => {
      if (
        statement.type !== "ExpressionStatement" ||
        statement.expression.type !== "CallExpression"
      ) {
        return [];
      }
      const { callee, arguments: args } = statement.expression;
      const [title, body] = args;
      const matrix = tmpdirFixture ? tmpdirFixtureMatrix(callee) : undefined;
      const caseCallee =
        callee.type === "Identifier" && callee.name === (tmpdirFixture ? "tmpdirTest" : "it");
      return (caseCallee || matrix) &&
        args.length === 2 &&
        title?.type === "StringLiteral" &&
        body?.type === "ArrowFunctionExpression" &&
        (tmpdirFixture
          ? hasTmpdirParameter(matrix ? body.params.slice(1) : body.params)
          : body.params.length === 0) &&
        body.start != null &&
        body.end != null
        ? [
            {
              title: title.value,
              caseNode: statement.expression,
              callback: text.slice(body.start, body.end),
              matrix,
            },
          ]
        : [];
    }),
    ({ title }) => title,
  );
  if (titles === undefined && (byTitle.size === 0 || byTitle.size !== suite.length)) {
    throw new Error(
      `Expected only unique literal tests in pinned suite: ${path} > ${qualifiedName}`,
    );
  }
  return Promise.all(
    (titles ?? [...byTitle.keys()]).map(async (title) => {
      const name = `${qualifiedName} > ${title}`;
      const matches = byTitle.get(title);
      const match = matches?.[0];
      if (!match || matches?.length !== 1) {
        throw new Error(`Expected one pinned test: ${path} > ${name}`);
      }
      const { caseNode, callback, matrix } = match;
      const rows = matrix ? `const pinnedRows = ${text.slice(matrix.start!, matrix.end!)};\n` : "";
      const invocation = matrix
        ? "for (const row of pinnedRows) await runPinned(row, { tmpdir: tmpDir, expect });"
        : `await runPinned(${tmpdirFixture ? "{ tmpdir: tmpDir, expect }" : ""});`;
      const { code } = await transform(`${setup}\n${rows}const runPinned = (${callback});`, {
        loader: "ts",
        sourcefile: path,
      });
      const proof = proofFor(path, sha256, text, name, caseNode);
      return {
        name,
        probeNames: matrix
          ? matrix.elements.map((_, index) => `${name} [row ${index + 1}]`)
          : [name],
        async run(
          bindings: Bindings,
          options: { record?: boolean; sharedBindings?: readonly (keyof Bindings & string)[] } = {},
        ) {
          const values = Object.entries(bindings);
          const names = values.map(([key]) => key);
          const shared = options.sharedBindings ?? [];
          if (tmpdirFixture && (typeof bindings.tmpDir !== "string" || !names.includes("expect"))) {
            throw new Error("Missing tmpdir fixture bindings");
          }
          for (const key of shared) {
            if (!names.includes(key)) throw new Error(`Missing shared upstream binding: ${key}`);
          }
          const invoke = new Function(
            ...names,
            `"use strict"; ${code}\nreturn (async () => {
              ${invocation}
              return [${shared.join(",")}];
            })();`,
          ) as (...values: unknown[]) => Promise<unknown[]>;
          const updated = await invoke(...values.map(([, value]) => value));
          for (const [index, key] of shared.entries()) {
            bindings[key] = updated[index] as Bindings[typeof key];
          }
          if (options.record !== false) {
            recordPinnedTest(matrix ? { ...proof, rows: matrix.elements.length } : proof);
          }
        },
      };
    }),
  );
}

function hasTmpdirParameter(params: ArrowFunctionExpression["params"]) {
  const [param] = params;
  if (params.length !== 1 || param?.type !== "ObjectPattern") return false;
  const keys = param.properties.map((prop) =>
    prop.type === "ObjectProperty" && prop.shorthand && prop.key.type === "Identifier"
      ? prop.key.name
      : "",
  );
  return keys.sort().join(",") === "expect,tmpdir";
}

function tmpdirFixtureMatrix(callee: CallExpression["callee"]) {
  if (
    callee.type !== "CallExpression" ||
    callee.callee.type !== "MemberExpression" ||
    callee.callee.computed ||
    callee.callee.object.type !== "Identifier" ||
    callee.callee.object.name !== "tmpdirTest" ||
    callee.callee.property.type !== "Identifier" ||
    callee.callee.property.name !== "for" ||
    callee.arguments.length !== 1
  ) {
    return;
  }
  const [matrix] = callee.arguments;
  if (matrix?.type === "ArrayExpression" && matrix.elements.length && pureData(matrix, new Set())) {
    return matrix;
  }
}

/** Replay cases in source order while carrying the named suite variables between them. */
export async function replayPinnedTests<Bindings extends Record<string, unknown>>(
  cases: readonly Pick<Awaited<ReturnType<typeof selectedPinnedTests>>[number], "name" | "run">[],
  bindings: Bindings & { expect: typeof expect },
  sharedBindings: readonly (keyof Bindings & string)[] = [],
) {
  const failures: Error[] = [];
  for (const test of cases) {
    const calls = bindings.expect.getState().assertionCalls;
    try {
      await test.run(bindings, { sharedBindings });
      bindings.expect(bindings.expect.getState().assertionCalls, test.name).toBeGreaterThan(calls);
    } catch (error) {
      failures.push(new Error(test.name, { cause: error }));
    }
  }
  if (failures.length) {
    const details = failures.map(
      ({ message, cause }) =>
        `${message}: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
    throw new PinnedTestReplayError(failures, details.join("\n"));
  }
}

function literalStrings(node: unknown, values: Set<string>) {
  if (typeof node !== "object" || node === null) return;
  if (
    "type" in node &&
    node.type === "StringLiteral" &&
    "value" in node &&
    typeof node.value === "string"
  ) {
    values.add(node.value);
    return;
  }
  for (const child of Object.values(node)) literalStrings(child, values);
}

function pureData(value: unknown, constants: ReadonlySet<string>): boolean {
  if (!value || typeof value !== "object" || !("type" in value)) return false;
  switch (value.type) {
    case "TSAsExpression":
    case "TSSatisfiesExpression":
      return "expression" in value && pureData(value.expression, constants);
    case "ArrowFunctionExpression":
      return (
        "async" in value &&
        !value.async &&
        "params" in value &&
        Array.isArray(value.params) &&
        value.params.length === 0 &&
        "body" in value &&
        typeof value.body === "object" &&
        value.body !== null &&
        "type" in value.body &&
        value.body.type === "BlockStatement" &&
        "body" in value.body &&
        Array.isArray(value.body.body) &&
        value.body.body.length === 0
      );
    case "StringLiteral":
    case "NumericLiteral":
    case "BooleanLiteral":
    case "NullLiteral":
      return true;
    case "Identifier":
      return "name" in value && typeof value.name === "string" && constants.has(value.name);
    case "TemplateLiteral":
      return (
        "expressions" in value &&
        Array.isArray(value.expressions) &&
        value.expressions.every((expression) => pureData(expression, constants))
      );
    case "ArrayExpression":
      return (
        "elements" in value &&
        Array.isArray(value.elements) &&
        value.elements.every((item) => pureData(item, constants))
      );
    case "ObjectExpression":
      return (
        "properties" in value &&
        Array.isArray(value.properties) &&
        value.properties.every(
          (prop: Record<string, unknown>) =>
            prop.type === "ObjectProperty" && !prop.computed && pureData(prop.value, constants),
        )
      );
    default:
      return false;
  }
}

/** Reuse a nested suite with data-only setup and explicitly named source helpers. */
export async function pinnedPureTests<Bindings extends Record<string, unknown>>(
  path: string,
  sha256: string,
  allowedImports: Readonly<Record<string, readonly string[]>>,
  sourceHelpers: readonly string[] = [],
  select: (parts: readonly string[]) => boolean = () => true,
  fixtureHelpers: readonly string[] = [],
) {
  const { text, statements } = await pinnedModule(path, sha256);
  type Statement = (typeof statements)[number];
  const inputs = new Set<string>();
  const names = new Set<string>();
  const cases: {
    name: string;
    callback: string;
    isAsync: boolean;
    setup: readonly string[];
    rows: string[][];
    proof: ReturnType<typeof proofFor> & { rows?: number };
  }[] = [];

  function collect(
    statements: readonly Statement[],
    suites: readonly string[],
    inherited: readonly string[] = [],
    inheritedConstants: ReadonlySet<string> = new Set(),
  ) {
    const setup = [...inherited];
    const constants = new Set(inheritedConstants);
    for (const statement of statements) {
      if (
        statement.type === "TSInterfaceDeclaration" ||
        statement.type === "TSTypeAliasDeclaration"
      ) {
        continue;
      }
      if (suites.length === 0 && statement.type === "ImportDeclaration") {
        if (statement.importKind === "type") continue;
        const allowed =
          statement.source.value === "vitest"
            ? ["describe", "expect", "it"]
            : allowedImports[statement.source.value];
        if (
          allowed &&
          statement.specifiers.length &&
          statement.specifiers.every(
            (specifier) =>
              (specifier.type === "ImportSpecifier" &&
                specifier.imported.type === "Identifier" &&
                specifier.imported.name === specifier.local.name &&
                allowed.includes(specifier.local.name)) ||
              (specifier.type === "ImportNamespaceSpecifier" &&
                allowed.includes(`* as ${specifier.local.name}`)),
          )
        ) {
          continue;
        }
        throw new Error(`Unsupported pure-suite import in ${path}`);
      }
      if (
        suites.length === 0 &&
        statement.type === "FunctionDeclaration" &&
        statement.id &&
        fixtureHelpers.includes(statement.id.name)
      ) {
        continue;
      }
      if (
        statement.type === "FunctionDeclaration" &&
        statement.id &&
        sourceHelpers.includes(statement.id.name) &&
        !statement.generator &&
        statement.start != null &&
        statement.end != null
      ) {
        setup.push(text.slice(statement.start, statement.end));
        continue;
      }
      if (
        statement.type === "VariableDeclaration" &&
        statement.kind === "const" &&
        statement.start != null &&
        statement.end != null &&
        statement.declarations.every(({ id, init }) => {
          if (id.type !== "Identifier" || !pureData(init, constants)) return false;
          constants.add(id.name);
          return true;
        })
      ) {
        setup.push(text.slice(statement.start, statement.end));
        continue;
      }
      if (
        statement.type !== "ExpressionStatement" ||
        statement.expression.type !== "CallExpression"
      ) {
        throw new Error(`Unsupported pure-suite statement in ${path}`);
      }
      const { callee, arguments: args } = statement.expression;
      const [title, body] = args;
      if (
        args.length !== 2 ||
        title?.type !== "StringLiteral" ||
        body?.type !== "ArrowFunctionExpression" ||
        body.body.type !== "BlockStatement" ||
        body.start == null ||
        body.end == null
      ) {
        throw new Error(`Unsupported pure-suite callback in ${path}`);
      }
      if (callee.type === "Identifier" && callee.name === "describe" && !body.params.length) {
        if (body.async) throw new Error(`Unsupported asynchronous pure-suite setup in ${path}`);
        collect(body.body.body, [...suites, title.value], setup, constants);
        continue;
      }
      const parts = [...suites, title.value];
      if (!select(parts)) continue;
      const name = parts.join(" > ");
      if (suites.length === 0 || names.has(name)) {
        throw new Error(`Unsupported pure-suite case ${name} in ${path}`);
      }
      let rows: string[][];
      if (callee.type === "Identifier" && callee.name === "it" && !body.params.length) {
        rows = [[]];
      } else if (
        callee.type === "CallExpression" &&
        callee.arguments.length === 1 &&
        callee.callee.type === "MemberExpression" &&
        !callee.callee.computed &&
        callee.callee.object.type === "Identifier" &&
        callee.callee.object.name === "it" &&
        callee.callee.property.type === "Identifier" &&
        ["each", "for"].includes(callee.callee.property.name)
      ) {
        const spreadRow = callee.callee.property.name === "each";
        const input = callee.arguments[0];
        const matrix =
          input?.type === "TSAsExpression" || input?.type === "TSSatisfiesExpression"
            ? input.expression
            : input;
        if (matrix?.type !== "ArrayExpression" || !matrix.elements.length) {
          throw new Error(`Unsupported pure-suite matrix for ${name} in ${path}`);
        }
        rows = matrix.elements.map((row) => {
          const args = spreadRow && row?.type === "ArrayExpression" ? row.elements : [row];
          if (args.length !== body.params.length) {
            throw new Error(`Unsupported pure-suite row for ${name} in ${path}`);
          }
          return args.map((value): string => {
            const unsupported = () =>
              new Error(`Unsupported pure-suite argument for ${name} in ${path}`);
            if (value?.start == null || value.end == null) throw unsupported();
            if (pureData(value, constants)) {
              literalStrings(value, inputs);
            } else if (
              value.type !== "NewExpression" ||
              value.callee.type !== "Identifier" ||
              value.callee.name !== "URLSearchParams" ||
              value.arguments.length > 1 ||
              (value.arguments[0] !== undefined && !pureData(value.arguments[0], constants))
            ) {
              throw unsupported();
            }
            return text.slice(value.start, value.end);
          });
        });
      } else {
        throw new Error(`Unsupported pure-suite case ${name} in ${path}`);
      }
      names.add(name);
      literalStrings(body.body, inputs);
      const callback = text.slice(body.start, body.end);
      const proof = proofFor(path, sha256, text, name, statement.expression);
      cases.push({
        name,
        callback,
        isAsync: body.async,
        setup: [...setup],
        rows,
        proof: callee.type === "Identifier" ? proof : { ...proof, rows: rows.length },
      });
    }
  }

  collect(statements, []);
  if (!cases.length) throw new Error(`Empty pure suite in ${path}`);
  const definitions = cases.map(
    ({ callback, setup, rows }) =>
      `(() => { ${setup.join("\n")}\nreturn { callback: (${callback}), rows: [${rows.map((row) => `[${row.join(",")}]`).join(",")}] }; })()`,
  );
  const { code } = await transform(`const pinnedCases = [${definitions.join(",\n")}];`, {
    loader: "ts",
    sourcefile: path,
  });
  function callbacksFor(bindings: Bindings) {
    const values = Object.entries(bindings);
    const bind = new Function(
      ...values.map(([key]) => key),
      `"use strict"; ${code}\nreturn pinnedCases;`,
    ) as (
      ...input: unknown[]
    ) => { callback: (...args: unknown[]) => unknown; rows: unknown[][] }[];
    return bind(...values.map(([, value]) => value));
  }
  async function runCase(callbacks: ReturnType<typeof callbacksFor>, index: number, record = true) {
    const { callback, rows } = callbacks[index]!;
    for (const row of rows) await callback(...row);
    if (record) recordPinnedTest(cases[index]!.proof);
  }
  return {
    inputs: [...inputs],
    cases: cases.map(({ name }, index) => ({
      name,
      run(bindings: Bindings, options: { record?: boolean } = {}) {
        return runCase(callbacksFor(bindings), index, options.record);
      },
    })),
    run(bindings: Bindings, options: { record?: boolean } = {}) {
      if (cases.some(({ isAsync }) => isAsync)) {
        throw new Error(`The pinned suite at ${path} requires asynchronous replay`);
      }
      const callbacks = callbacksFor(bindings);
      cases.forEach(({ proof }, index) => {
        const { callback, rows } = callbacks[index]!;
        for (const row of rows) callback(...row);
        if (options.record !== false) recordPinnedTest(proof);
      });
    },
    async runAsync(bindings: Bindings, options: { record?: boolean } = {}) {
      const callbacks = callbacksFor(bindings);
      for (const index of cases.keys()) {
        await runCase(callbacks, index, options.record);
      }
    },
  };
}
