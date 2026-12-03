import { readdir, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, posix, relative } from "node:path";

import { parse } from "@babel/parser";
import type { NodePath } from "@babel/traverse";
import { createInstrumenter } from "istanbul-lib-instrument";

import {
  adapterCallbackCases,
  adapterCallbackSources,
} from "../../../reference-server/fixtures/adapter-callbacks";
import { verifyAdapterCallbackManifest } from "./adapter-callback-manifest";
import { digest, filesUnder, upstreamPin, writeJSON } from "./common";
import { controlFlowArms, instrumentControlFlow, type ControlProbe } from "./control-flow";
import { laterMemberChain } from "./optional-member";
import { upstreamSource, verifiedPublishedRoots, withPublishedArchive } from "./source";

const require = createRequire(import.meta.url);

type Node = {
  type: string;
  start: number;
  end: number;
  loc?: { start: { line: number } };
  [key: string]: unknown;
};

export type Source = {
  id: string;
  package: string;
  path: string;
  origin: "published" | "repository";
  sha256: string;
  entrypoints?: Record<string, { runtime: string[]; types: string[] }>;
};

export type Surface = {
  id: string;
  source: string;
  kind:
    | "package"
    | "source-file"
    | "export"
    | "option"
    | "upstream-test"
    | "test-file"
    | "branch"
    | "function"
    | "unmeasured-control-flow";
  name: string;
  line: number;
  start?: number;
  end?: number;
  snippetHash?: string;
  declarationHash?: string;
  dynamic?: boolean;
  literalRows?: number;
  reexport?: { specifier: string; name: string };
  localExport?: { name: string; types: boolean; declaration: boolean };
  controlProbe?: ControlProbe;
};

export type SourceMutation = {
  id: string;
  source: string;
  sourceHash: string;
  start: number;
  end: number;
  original: string;
  replacement: string;
  operator: "negate-condition" | "boundary" | "omit-effect";
  line: number;
};

export type Inventory = {
  schemaVersion: 1;
  version: string;
  commit: string;
  digest: string;
  sources: Source[];
  surfaces: Surface[];
  mutations: SourceMutation[];
};

export type RuntimeInventory = Pick<Inventory, "version" | "commit" | "digest"> & {
  sources: Pick<Source, "id" | "sha256">[];
  controlProbes: { id: string; source: string; probe: ControlProbe }[];
};

export type RuntimeMutation = {
  inventoryDigest: string;
  mutation: SourceMutation;
};

const declarationMetadata = new Set([
  "start",
  "end",
  "loc",
  "extra",
  "leadingComments",
  "trailingComments",
  "innerComments",
]);

/** A fixture worker needs load anchors and probe coordinates. The full inventory stays with the report. */
export async function writeRuntimeInventory(path: string, inventory: Inventory) {
  const { version, commit, digest } = inventory;
  const runtime: RuntimeInventory = {
    version,
    commit,
    digest,
    sources: inventory.sources
      .filter(({ origin, path }) => origin === "published" && /\.[cm]?js$/.test(path))
      .map(({ id, sha256 }) => ({ id, sha256 })),
    controlProbes: inventory.surfaces.flatMap(({ id, source, controlProbe }) =>
      controlProbe ? [{ id, source, probe: controlProbe }] : [],
    ),
  };
  await writeJSON(path, runtime);
}

function node(value: unknown): value is Node {
  return !!value && typeof value === "object" && "type" in value && typeof value.type === "string";
}

function children(value: Node): Node[] {
  return Object.entries(value)
    .filter(
      ([key]) =>
        ![
          "loc",
          "comments",
          "leadingComments",
          "trailingComments",
          "innerComments",
          "extra",
        ].includes(key),
    )
    .flatMap(([, child]) =>
      Array.isArray(child) ? child.filter(node) : node(child) ? [child] : [],
    );
}

function named(value: unknown): string | undefined {
  if (!node(value)) {
    return;
  }
  if (value.type === "Identifier") {
    return String(value.name);
  }
  if (value.type === "StringLiteral") {
    return String(value.value);
  }
}

function parseSource(source: string, types: boolean) {
  return parse(source, {
    sourceType: "module",
    plugins: types ? ["typescript", "jsx"] : [],
    errorRecovery: false,
  });
}

function ast(source: string, types: boolean): Node {
  return parseSource(source, types) as unknown as Node;
}

function surface(
  source: Source,
  text: string,
  value: Node,
  kind: Surface["kind"],
  name: string,
): Surface {
  return {
    id: `${source.id}#${kind}:${value.start}:${value.end}:${name}`,
    source: source.id,
    kind,
    name,
    line: value.loc?.start.line ?? 1,
    start: value.start,
    end: value.end,
    snippetHash: digest(text.slice(value.start, value.end)),
  };
}

function literalRowCount(call: Node, vitest: boolean): number | undefined {
  const { callee, arguments: args } = call;
  if (!node(callee) || callee.type !== "CallExpression" || !Array.isArray(args)) return;
  const member = callee.callee;
  const method = node(member) && named(member.property);
  if (
    !node(member) ||
    member.type !== "MemberExpression" ||
    member.computed ||
    !node(member.object) ||
    member.object.type !== "Identifier" ||
    (method !== "each" && method !== "for") ||
    !Array.isArray(callee.arguments) ||
    callee.arguments.length !== 1 ||
    args.length !== 2 ||
    args[0]?.type !== "StringLiteral"
  ) {
    return;
  }
  const [input] = callee.arguments;
  const matrix =
    input?.type === "TSAsExpression" || input?.type === "TSSatisfiesExpression"
      ? input.expression
      : input;
  const callback = args[1];
  if (
    matrix?.type !== "ArrayExpression" ||
    !Array.isArray(matrix.elements) ||
    !matrix.elements.length ||
    callback?.type !== "ArrowFunctionExpression" ||
    !Array.isArray(callback.params) ||
    !callback.params.length ||
    !callback.params.every(
      (param: unknown) =>
        node(param) && ["Identifier", "ObjectPattern", "ArrayPattern"].includes(param.type),
    )
  ) {
    return;
  }
  // Vitest .for passes the row and also makes its optional test context available.
  const width =
    vitest && method === "for" && callback.params.length === 2 ? 1 : callback.params.length;
  if (
    matrix.elements.every((row: unknown) => {
      if (!node(row) || row.type === "SpreadElement") return false;
      const values = method === "each" && row.type === "ArrayExpression" ? row.elements : [row];
      return (
        Array.isArray(values) &&
        values.length === width &&
        values.every((value: unknown) => node(value) && value.type !== "SpreadElement")
      );
    })
  ) {
    return matrix.elements.length;
  }
}

/** Extract from upstream alone. Test templates stay templates; no guessed parameter expansion. */
export function sourceSurfaces(source: Source, text: string): Surface[] {
  const root = ast(text, /\.[cm]?tsx?$/.test(source.path));
  const result: Surface[] = [];
  type TestBinding = "suite" | "case" | "vitest-case";
  const bindings = new Map<string, TestBinding>();
  const modifiers = new Set([
    "each",
    "for",
    "runIf",
    "skipIf",
    "skip",
    "only",
    "todo",
    "concurrent",
    "sequential",
    "fails",
  ]);

  function testRoot(
    value: unknown,
    scope: ReadonlyMap<string, TestBinding>,
  ): TestBinding | undefined {
    if (!node(value)) {
      return;
    }

    if (value.type === "Identifier") {
      return scope.get(String(value.name));
    }

    if (
      value.type === "MemberExpression" &&
      !value.computed &&
      modifiers.has(named(value.property) ?? "")
    ) {
      return testRoot(value.object, scope);
    }

    if (value.type === "CallExpression") {
      return testRoot(value.callee, scope);
    }

    if (value.type === "TaggedTemplateExpression") {
      return testRoot(value.tag, scope);
    }
  }

  const program = root.program as Node;
  const topLevel = new Set(program.body as Node[]);
  const imports = new Map<string, NonNullable<Surface["reexport"]>>();

  for (const value of topLevel) {
    if (value.type !== "ImportDeclaration") continue;
    const from = named(value.source);
    if (!from) continue;
    for (const specifier of value.specifiers as Node[]) {
      const imported =
        specifier.type === "ImportDefaultSpecifier" ? "default" : named(specifier.imported);
      const local = named(specifier.local);
      if (!local || !imported) continue;
      imports.set(local, { specifier: from, name: imported });
      if (
        ["vitest", "bun:test", "node:test"].includes(from) &&
        ["test", "it", "describe", "suite"].includes(imported)
      ) {
        bindings.set(
          local,
          ["describe", "suite"].includes(imported)
            ? "suite"
            : from === "vitest"
              ? "vitest-case"
              : "case",
        );
      }
    }
  }

  function options(value: Node, parent: string) {
    // Callback arguments describe hook context, not additional configuration keys.
    if (
      [
        "TSFunctionType",
        "TSMethodSignature",
        "TSCallSignatureDeclaration",
        "TSConstructorType",
      ].includes(value.type)
    ) {
      return;
    }
    if (value.type === "TSPropertySignature") {
      const name =
        named(value.key) ?? text.slice((value.key as Node).start, (value.key as Node).end);
      parent = `${parent}.${name}`;
      const signature = JSON.stringify(value, (key, entry: unknown) =>
        declarationMetadata.has(key) ? undefined : entry,
      );
      result.push({
        ...surface(source, text, value, "option", parent),
        declarationHash: digest(signature),
      });
    }
    for (const child of children(value)) {
      options(child, parent);
    }
  }

  function visit(value: Node, scope: Map<string, TestBinding>, suites: string[]) {
    let nested = suites;

    if (
      ["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"].includes(value.type)
    ) {
      scope = new Map(scope);
      for (const param of (value.params as Node[]) ?? []) {
        const name = named(param);
        if (name) {
          scope.delete(name);
        }
      }
    }

    if (value.type === "BlockStatement") {
      scope = new Map(scope);
    }

    if (value.type === "VariableDeclarator" && named(value.id)) {
      const name = named(value.id)!;
      const init = value.init;
      const extended =
        node(init) &&
        init.type === "CallExpression" &&
        node(init.callee) &&
        init.callee.type === "MemberExpression" &&
        named(init.callee.property) === "extend"
          ? testRoot(init.callee.object, scope)
          : undefined;
      scope.delete(name);

      if (extended) {
        scope.set(name, extended);
      }
    }

    if (value.type === "CallExpression") {
      const kind = testRoot(value.callee, scope);
      const args = value.arguments as Node[];
      const title = args[0];
      const callback = args.some((arg) =>
        ["ArrowFunctionExpression", "FunctionExpression"].includes(arg.type),
      );
      const deferred = text
        .slice((value.callee as Node).start, (value.callee as Node).end)
        .endsWith(".todo");

      if (
        kind &&
        title &&
        (callback || deferred) &&
        !["ObjectExpression", "ArrayExpression", "ArrowFunctionExpression"].includes(title.type)
      ) {
        const name =
          title.type === "StringLiteral" ? String(title.value) : text.slice(title.start, title.end);
        if (kind !== "suite") {
          const literalRows = literalRowCount(value, kind === "vitest-case");
          result.push({
            ...surface(source, text, value, "upstream-test", [...suites, name].join(" > ")),
            dynamic: title.type !== "StringLiteral" || (value.callee as Node).type !== "Identifier",
            ...(literalRows === undefined ? {} : { literalRows }),
          });
        } else {
          nested = [...suites, name];
        }
      }
    }

    if (
      ["TSTypeAliasDeclaration", "TSInterfaceDeclaration"].includes(value.type) &&
      /(?:Options|Config)$/.test(named(value.id) ?? "")
    ) {
      options(value, named(value.id)!);
    }

    if (value.type === "ExportNamedDeclaration") {
      if (node(value.declaration)) {
        const declaration = value.declaration;
        const declarations =
          declaration.type === "VariableDeclaration"
            ? (declaration.declarations as Node[])
            : [declaration];
        for (const item of declarations) {
          const name = named(item.id);
          if (name) {
            const entry = surface(source, text, item, "export", name);
            if (topLevel.has(value)) {
              entry.localExport = {
                name,
                types:
                  value.exportKind === "type" ||
                  declaration.type === "TSInterfaceDeclaration" ||
                  declaration.type === "TSTypeAliasDeclaration",
                declaration: true,
              };
            }
            result.push(entry);
          }
        }
      }
      for (const specifier of (value.specifiers as Node[]) ?? []) {
        const name = named(specifier.exported);
        if (name) {
          const entry = surface(source, text, specifier, "export", name);
          const original = named(specifier.local);
          if (specifier.type === "ExportSpecifier" && original && topLevel.has(value)) {
            const from = named(value.source);
            const reexport = from ? { specifier: from, name: original } : imports.get(original);
            if (reexport) entry.reexport = reexport;
            else
              entry.localExport = {
                name: original,
                types: value.exportKind === "type" || specifier.exportKind === "type",
                declaration: false,
              };
          }
          result.push(entry);
        }
      }
    }

    if (value.type === "ExportAllDeclaration") {
      result.push(surface(source, text, value, "export", `* from ${named(value.source)}`));
    }

    if (value.type === "ExportDefaultDeclaration") {
      result.push(surface(source, text, value, "export", "default"));
    }

    for (const child of children(value)) {
      visit(child, scope, nested);
    }
  }

  visit(root, bindings, []);
  return result;
}

function relativeModulePaths(source: Source, specifier: string): string[] {
  if ((!specifier.startsWith("./") && !specifier.startsWith("../")) || /[?#\0]/.test(specifier)) {
    return [];
  }
  const path = posix.join(posix.dirname(source.path), specifier);
  const ext = posix.extname(path);
  const base = ext ? path.slice(0, -ext.length) : path;
  if (/\.d\.[cm]?ts$/.test(source.path)) {
    switch (ext) {
      case ".mjs":
        return [`${base}.d.mts`];
      case ".cjs":
        return [`${base}.d.cts`];
      case ".js":
        return [`${base}.d.ts`];
      default:
        return /\.d\.[cm]?ts$/.test(path) ? [path] : [];
    }
  }
  if (source.origin === "published") return [path];
  switch (ext) {
    case ".js":
      return [path, `${base}.ts`, `${base}.tsx`];
    case ".mjs":
      return [path, `${base}.mts`];
    case ".cjs":
      return [path, `${base}.cts`];
    case "":
      return [path, `${path}.ts`, `${path}.tsx`, `${path}/index.ts`, `${path}/index.tsx`];
    default:
      return [path];
  }
}

export function publishedEntrypoints(exports: unknown): NonNullable<Source["entrypoints"]> {
  const entries =
    exports && typeof exports === "object" && !Array.isArray(exports)
      ? Object.entries(exports)
      : [];
  const subpaths: [string, unknown][] = entries.some(([name]) => name.startsWith("."))
    ? entries
    : [[".", exports]];
  const result: NonNullable<Source["entrypoints"]> = Object.create(null);
  for (const [name, target] of subpaths) {
    if (!(name === "." || name.startsWith("./")) || name.includes("*")) continue;
    const runtime = new Set<string>();
    const types = new Set<string>();
    let runtimeBlocked = false;
    let typesBlocked = false;
    const collect = (value: unknown, typesCondition = false) => {
      if (typeof value === "string") {
        const path = value.startsWith("./") ? value.slice(2) : "";
        const declarations = typesCondition || /\.d\.[cm]?ts$/.test(path);
        if (path && !/[?#*\\]/.test(path) && posix.normalize(path) === path) {
          (declarations ? types : runtime).add(path);
        } else if (declarations) typesBlocked = true;
        else runtimeBlocked = true;
      } else if (value && typeof value === "object") {
        for (const [condition, child] of Object.entries(value)) {
          collect(child, typesCondition || condition === "types" || condition.startsWith("types@"));
        }
      } else if (typesCondition) typesBlocked = true;
      else runtimeBlocked = true;
    };
    collect(target);
    result[name] = {
      runtime: runtimeBlocked ? [] : [...runtime].sort(),
      types: typesBlocked ? [] : [...types].sort(),
    };
  }
  return result;
}

function publishedPackageReference(specifier: string) {
  const segments = specifier.split("/");
  const packageSegments = specifier.startsWith("@") ? 2 : 1;
  const packageName = segments.slice(0, packageSegments).join("/");
  if (!packageName || segments.length < packageSegments || /[?#:\\]/.test(specifier)) return;
  const subpath = segments.slice(packageSegments);
  return { packageName, entrypoint: subpath.length ? `./${subpath.join("/")}` : "." };
}

/** Index only named exports that resolve to the same unambiguous binding. */
export function exportAliasEdges(inventory: Inventory): ReadonlyMap<string, Set<string>> {
  const sourceKey = (source: Source, path = source.path) =>
    JSON.stringify([source.origin, source.package, path]);
  const exportKey = (source: string, name: string) => JSON.stringify([source, name]);
  const sources = new Map(inventory.sources.map((source) => [source.id, source]));
  const modules = Map.groupBy(inventory.sources, (source) => sourceKey(source));
  const exports = Map.groupBy(
    inventory.surfaces.filter((entry) => entry.kind === "export"),
    (entry) => exportKey(entry.source, entry.name),
  );
  const edges = new Map<string, Set<string>>();
  const connect = (from: string, to: string) => {
    const existing = edges.get(from);
    if (existing) existing.add(to);
    else edges.set(from, new Set([to]));
  };
  const connectPair = (from: string, to: string) => {
    connect(from, to);
    connect(to, from);
  };

  const localBindings = Map.groupBy(
    inventory.surfaces.filter((entry) => entry.kind === "export" && entry.localExport),
    (entry) => JSON.stringify([entry.source, entry.localExport!.name, entry.localExport!.types]),
  );
  for (const [first, ...others] of localBindings.values()) {
    if (!first || !others.length) continue;
    if ([first, ...others].filter((entry) => entry.localExport!.declaration).length > 1) continue;
    for (const alias of others) connectPair(first.id, alias.id);
  }

  for (const entry of inventory.surfaces) {
    if (entry.kind !== "export" || !entry.reexport) continue;
    const source = sources.get(entry.source);
    if (!source) continue;
    const { specifier, name } = entry.reexport;
    let targetPackage = source;
    let paths = relativeModulePaths(source, specifier);
    if (!paths.length && source.origin === "published") {
      const reference = publishedPackageReference(specifier);
      if (!reference) continue;
      const manifest = sources.get(`npm:${reference.packageName}/package.json`);
      const entrypoint = manifest?.entrypoints?.[reference.entrypoint];
      if (!manifest || !entrypoint) continue;
      targetPackage = manifest;
      paths = /\.d\.[cm]?ts$/.test(source.path) ? entrypoint.types : entrypoint.runtime;
      if (paths.length !== 1) continue;
    }
    const targets = paths.flatMap((path) => modules.get(sourceKey(targetPackage, path)) ?? []);
    const [target] = targets;
    if (targets.length !== 1 || !target || target.id === entry.source) continue;
    const definitions = exports.get(exportKey(target.id, name));
    if (definitions?.length !== 1) continue;
    connectPair(entry.id, definitions[0]!.id);
  }
  return edges;
}

/** An unchanged emitted option declaration is separately listed in the published archive. */
export function matchingOptionDeclarations(inventory: Inventory): ReadonlyArray<[string, string]> {
  const moduleKey = new Map<string, string>();
  for (const source of inventory.sources) {
    const stem =
      source.origin === "repository"
        ? /^packages\/[^/]+\/src\/(.+)\.[cm]?tsx?$/.exec(source.path)?.[1]
        : /^dist\/(.+)\.d\.[cm]?ts$/.exec(source.path)?.[1];
    if (stem) moduleKey.set(source.id, JSON.stringify([source.package, stem]));
  }
  const modules = Map.groupBy(moduleKey, ([, key]) => key);
  const sources = new Map(inventory.sources.map(({ id, origin }) => [id, origin]));
  const options = Map.groupBy(
    inventory.surfaces.filter(
      ({ kind, source, declarationHash }) =>
        kind === "option" &&
        declarationHash &&
        modules.get(moduleKey.get(source) ?? "")?.length === 2,
    ),
    ({ source, name }) => JSON.stringify([moduleKey.get(source), name]),
  );
  const pairs: [string, string][] = [];
  for (const matches of options.values()) {
    const [left, right] = matches;
    if (matches.length !== 2 || !left || !right) continue;
    if (sources.get(left.source) === sources.get(right.source)) continue;
    if (left.declarationHash === right.declarationHash) pairs.push([left.id, right.id]);
  }
  return pairs;
}

function controlProbe(value: Node, inCallee: boolean): ControlProbe | undefined {
  if (value.type === "OptionalCallExpression") return;
  if (value.type === "OptionalMemberExpression") {
    // Wrapping a callable operand can alter native TypeError diagnostics even when
    // receiver binding and short-circuiting are otherwise preserved.
    if (value.optional !== true || inCallee) return;
    const operand = value.object;
    if (!node(operand) || operand.type === "Super") return;
    // Keep an earlier optional segment within the original short-circuit chain.
    if (operand.type === "OptionalMemberExpression" || operand.type === "OptionalCallExpression") {
      return;
    }
    return { kind: "nullable", start: operand.start, end: operand.end };
  }
  if (
    ["ForStatement", "WhileStatement", "DoWhileStatement"].includes(value.type) &&
    node(value.test)
  ) {
    return { kind: "condition", start: value.test.start, end: value.test.end };
  }
  if (node(value.body)) {
    return {
      kind: "body",
      start: value.body.start,
      end: value.body.end,
      block: value.body.type === "BlockStatement",
    };
  }
}

function localNullableProbe(path: NodePath): ControlProbe | undefined {
  const operand = path.isOptionalCallExpression()
    ? path.get("callee")
    : path.isOptionalMemberExpression()
      ? path.get("object")
      : undefined;
  if (!operand?.isIdentifier() || !path.scope.getBinding(operand.node.name)) return;

  // Observe the lexical read before the same chain, keeping its callee spelling
  // and receiver. Grouping ends a chain even if the parent is optional as well.
  let root = path;
  for (
    let parent = root.parentPath;
    parent && !root.node.extra?.parenthesized;
    parent = root.parentPath
  ) {
    const inChain =
      (parent.isOptionalCallExpression() && root.key === "callee") ||
      (parent.isOptionalMemberExpression() && root.key === "object");
    if (!inChain) break;
    root = parent;
  }

  // A comma expression produces a value. A grouped member can still be a
  // reference for an enclosing call, tag, or delete.
  const parent = root.parentPath;
  if (root.isOptionalMemberExpression() && parent) {
    if (
      (root.key === "callee" &&
        (parent.isCallExpression() ||
          parent.isOptionalCallExpression() ||
          parent.isNewExpression())) ||
      (root.key === "tag" && parent.isTaggedTemplateExpression()) ||
      parent.isUnaryExpression({ operator: "delete" })
    ) {
      return;
    }
  }

  const { start, end } = root.node;
  if (start == null || end == null) return;
  return { kind: "local-nullable", start, end, binding: operand.node.name };
}

export function runtimeEvidence(source: Source, text: string) {
  const instrumenter = createInstrumenter({
    esModules: true,
    compact: true,
    coverageVariable: "__compatCoverage",
  });
  instrumenter.instrumentSync(text, source.id);
  const coverage = instrumenter.lastFileCoverage();
  const surfaces: Surface[] = [];
  type ProbeEntry = { id: string; probe: ControlProbe; entry: Surface };
  const controlProbes: ProbeEntry[] = [];
  const lexicalCandidates = new Map<object, Surface>();
  const memberCandidates = new Map<object, Surface>();
  const identifiers = new Set<string>();
  let directEval = false;

  for (const [id, branch] of Object.entries(coverage.branchMap)) {
    branch.locations.forEach((location, arm) =>
      surfaces.push({
        id: `${source.id}#branch:${id}:${arm}`,
        source: source.id,
        kind: "branch",
        name: `${branch.type} arm ${arm}`,
        line: location.start?.line ?? branch.loc.start.line,
      }),
    );
  }

  for (const [id, fn] of Object.entries(coverage.fnMap)) {
    surfaces.push({
      id: `${source.id}#function:${id}`,
      source: source.id,
      kind: "function",
      name: fn.name,
      line: fn.loc.start.line,
    });
  }

  const mutations: SourceMutation[] = [];

  function add(value: Node, operator: SourceMutation["operator"], replacement: string) {
    const original = text.slice(value.start, value.end);
    mutations.push({
      id: `${source.id}#${operator}:${value.start}:${value.end}`,
      source: source.id,
      sourceHash: source.sha256,
      start: value.start,
      end: value.end,
      original,
      replacement,
      operator,
      line: value.loc?.start.line ?? 1,
    });
  }

  function visit(value: Node, inCallee = false) {
    if (value.type === "Identifier") identifiers.add(String(value.name));
    if (
      value.type === "CallExpression" &&
      node(value.callee) &&
      value.callee.type === "Identifier" &&
      value.callee.name === "eval"
    ) {
      directEval = true;
    }
    // Babel uses the optional node types for the whole chain. Only a node
    // with an explicit optional operator makes a separate nullish check.
    const optionalCheck =
      (value.type === "OptionalMemberExpression" || value.type === "OptionalCallExpression") &&
      value.optional === true;
    if (
      optionalCheck ||
      [
        "ForStatement",
        "ForOfStatement",
        "ForInStatement",
        "WhileStatement",
        "DoWhileStatement",
        "CatchClause",
      ].includes(value.type)
    ) {
      const entry = surface(source, text, value, "unmeasured-control-flow", value.type);
      const probe = controlProbe(value, inCallee);
      if (probe) controlProbes.push({ id: entry.id, probe, entry });
      // Check the chain's actual consumer during traversal. A value inside
      // an argument or function body can be nested under an enclosing callee.
      if (optionalCheck && value.type === "OptionalMemberExpression") {
        memberCandidates.set(value, entry);
      }
      const operand = value.type === "OptionalCallExpression" ? value.callee : value.object;
      if (!probe && optionalCheck && node(operand) && operand.type === "Identifier") {
        lexicalCandidates.set(value, entry);
      }
      surfaces.push(entry);
    }

    if (["IfStatement", "ConditionalExpression"].includes(value.type) && node(value.test)) {
      add(value.test, "negate-condition", `!(${text.slice(value.test.start, value.test.end)})`);
    }

    if (
      value.type === "BinaryExpression" &&
      ["<", "<=", ">", ">="].includes(String(value.operator)) &&
      node(value.left) &&
      node(value.right)
    ) {
      const changed = { "<": "<=", "<=": "<", ">": ">=", ">=": ">" }[String(value.operator)]!;
      add(
        value,
        "boundary",
        `(${text.slice(value.left.start, value.left.end)}) ${changed} (${text.slice(value.right.start, value.right.end)})`,
      );
    }

    if (
      value.type === "AwaitExpression" &&
      node(value.argument) &&
      value.argument.type === "CallExpression" &&
      node(value.argument.callee) &&
      value.argument.callee.type === "MemberExpression"
    ) {
      const effect = named(value.argument.callee.property) ?? "";
      if (/^(?:delete|update|create|consume|send|revoke)/.test(effect)) {
        add(value, "omit-effect", "undefined");
      }
    }

    // Delivery callbacks are frequently passed to runInBackgroundOrAwait.
    if (
      value.type === "CallExpression" &&
      node(value.callee) &&
      value.callee.type === "MemberExpression" &&
      (named(value.callee.property) ?? "").startsWith("send")
    ) {
      add(value, "omit-effect", "undefined");
    }

    const callee = ["CallExpression", "NewExpression", "OptionalCallExpression"].includes(
      value.type,
    )
      ? value.callee
      : value.type === "TaggedTemplateExpression"
        ? value.tag
        : undefined;
    for (const child of children(value)) visit(child, inCallee || child === callee);
  }

  const tree = parseSource(text, false);
  visit(tree as unknown as Node);

  const localProbes: ProbeEntry[] = [];
  const memberChains: ProbeEntry[][] = [];
  // The edit map targets the original runtime file. Leave modules with an
  // upstream map or unsupported line separators on the existing path.
  const scanMemberChains =
    memberCandidates.size && !directEval && !/[\r\u2028\u2029]|sourceMappingURL\s*=/.test(text);
  let frameNumber = 0;
  if (lexicalCandidates.size || scanMemberChains) {
    const { default: traverse } = require("@babel/traverse") as typeof import("@babel/traverse");
    traverse(tree, {
      enter(path) {
        const entry = lexicalCandidates.get(path.node);
        if (entry) {
          const probe = localNullableProbe(path);
          if (probe) localProbes.push({ id: entry.id, probe, entry });
        }
        if (!scanMemberChains || !path.isOptionalMemberExpression()) return;
        const chain = laterMemberChain(path);
        if (!chain) return;
        const entries = chain.decisions.map((decision) => memberCandidates.get(decision));
        if (
          entries.some((entry) => !entry) ||
          chain.decisions.some(({ object }) => object.start == null || object.end == null)
        ) {
          return;
        }
        let frame: string;
        do frame = `__compatOptionalChain${frameNumber++}`;
        while (identifiers.has(frame));
        memberChains.push(
          chain.decisions.map(({ object }, index) => {
            const entry = entries[index]!;
            return {
              id: entry.id,
              entry,
              probe: {
                kind: "chain-nullable",
                frame,
                start: object.start!,
                end: object.end!,
                ...(index === entries.length - 1 && { initializeAt: chain.declaration }),
              },
            };
          }),
        );
      },
    });
  }

  // Probe insertion adds no line breaks or decision nodes. Keep branch and
  // function identities only when Istanbul agrees about the original counters.
  const shape = (file: typeof coverage) =>
    JSON.stringify([
      Object.entries(file.branchMap).map(([id, branch]) => [
        id,
        branch.type,
        branch.loc.start?.line,
        branch.locations.map((location) => location.start?.line),
      ]),
      Object.entries(file.fnMap).map(([id, fn]) => [id, fn.name, fn.loc.start.line]),
    ]);
  const originalShape = shape(coverage);
  function keepsCounters(probes: ProbeEntry[]) {
    if (!probes.length) return true;
    try {
      instrumenter.instrumentSync(instrumentControlFlow(text, probes), source.id);
      return originalShape === shape(instrumenter.lastFileCoverage());
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      return false;
    }
  }

  const combined = [...controlProbes, ...localProbes];
  let measured = keepsCounters(combined)
    ? combined
    : localProbes.length && keepsCounters(controlProbes)
      ? controlProbes
      : [];
  const measuredIds = new Set(measured.map(({ id }) => id));
  const usableChains = memberChains.filter(
    ([first, ...later]) => first && later.every(({ id }) => !measuredIds.has(id)),
  );
  if (usableChains.length) {
    const firstIds = new Set(usableChains.map(([first]) => first!.id));
    const withChains = [...measured.filter(({ id }) => !firstIds.has(id)), ...usableChains.flat()];
    if (keepsCounters(withChains)) measured = withChains;
  }
  for (const { id, probe, entry } of measured) {
    entry.controlProbe = probe;
    for (const arm of controlFlowArms(id, probe)) {
      surfaces.push({
        id: arm,
        source: source.id,
        kind: "branch",
        name: `${entry.name} ${arm.slice(arm.lastIndexOf("#") + 1)}`,
        line: entry.line,
      });
    }
  }
  return { surfaces, mutations };
}

async function buildInventory(): Promise<Inventory> {
  const sources: Source[] = [];
  const surfaces: Surface[] = [];
  const mutations: SourceMutation[] = [];
  const callbackPaths = new Set(
    adapterCallbackSources.modules.flatMap(({ sourcePath, runtimePath }) => [
      sourcePath,
      runtimePath,
    ]),
  );
  const callbackText = new Map<string, string>();

  const collectPublished = async (name: string, root: string) => {
    const text = await readFile(join(root, "package.json"), "utf8");
    const metadata = JSON.parse(text) as { exports?: unknown; bin?: unknown };
    const manifest: Source = {
      id: `npm:${name}/package.json`,
      package: name,
      path: "package.json",
      origin: "published",
      sha256: digest(text),
      entrypoints: publishedEntrypoints(metadata.exports),
    };
    sources.push(manifest);
    surfaces.push({
      id: `${manifest.id}#package`,
      source: manifest.id,
      kind: "package",
      name,
      line: 1,
    });
    const exports = metadata.exports;

    if (exports && typeof exports === "object") {
      for (const path of Object.keys(exports)) {
        surfaces.push({
          id: `${manifest.id}#export:${path}`,
          source: manifest.id,
          kind: "export",
          name: path,
          line: 1,
        });
      }
    }
    if (metadata.bin && typeof metadata.bin === "object") {
      for (const binary of Object.keys(metadata.bin)) {
        surfaces.push({
          id: `${manifest.id}#bin:${binary}`,
          source: manifest.id,
          kind: "export",
          name: binary,
          line: 1,
        });
      }
    }

    for (const path of (await filesUnder(join(root, "dist"))).filter((path) =>
      /\.(?:[cm]?js|d\.[cm]?ts)$/.test(path),
    )) {
      const text = await readFile(path, "utf8");
      const relativePath = relative(root, path).replaceAll("\\", "/");
      if (name === "@better-auth/test-utils" && callbackPaths.has(relativePath)) {
        callbackText.set(relativePath, text);
      }
      const source: Source = {
        id: `npm:${name}/${relativePath}`,
        package: name,
        path: relativePath,
        origin: "published",
        sha256: digest(text),
      };
      sources.push(source);
      surfaces.push(...sourceSurfaces(source, text));

      if (/\.[cm]?js$/.test(path)) {
        const evidence = runtimeEvidence(source, text);
        surfaces.push(...evidence.surfaces);
        mutations.push(...evidence.mutations);
      }
    }
  };
  const installed = await verifiedPublishedRoots();
  const installedNames = new Set(installed.map(({ name }) => name));
  const additional = Object.entries(upstreamPin.additionalPublishedIntegrities).filter(
    ([name]) => !installedNames.has(name),
  );
  const published = new Set([...installedNames, ...additional.map(([name]) => name)]);
  for (const { name, root } of installed) {
    await collectPublished(name, root);
  }
  for (const [name, integrity] of additional) {
    await withPublishedArchive(name, integrity, (root) => collectPublished(name, root));
  }

  const repository = await upstreamSource();

  try {
    for (const entry of (await readdir(join(repository, "packages"), { withFileTypes: true })).sort(
      (a, b) => a.name.localeCompare(b.name),
    )) {
      if (!entry.isDirectory()) {
        continue;
      }

      const root = join(repository, "packages", entry.name);
      const metadataPath = join(root, "package.json");
      const metadataText = await readFile(metadataPath, "utf8");
      const metadata = JSON.parse(metadataText) as {
        name: string;
        private?: boolean;
        version: string;
      };
      if (!metadata.private) {
        if (metadata.version !== upstreamPin.version || !published.delete(metadata.name)) {
          throw new Error(`Upstream package is missing its pinned distribution: ${metadata.name}`);
        }
      }
      const pkg: Source = {
        id: `git:packages/${entry.name}/package.json`,
        package: metadata.name,
        path: `packages/${entry.name}/package.json`,
        origin: "repository",
        sha256: digest(metadataText),
      };
      sources.push(pkg);
      surfaces.push({
        id: `${pkg.id}#package`,
        source: pkg.id,
        kind: "package",
        name: metadata.name,
        line: 1,
      });

      // All repository packages enter the denominator, including uninstalled plugins/adapters.
      for (const path of (await filesUnder(root)).filter((path) => /\.[cm]?[jt]sx?$/.test(path))) {
        const text = await readFile(path, "utf8");
        const relativePath = relative(repository, path).replaceAll("\\", "/");
        if (callbackPaths.has(relativePath)) callbackText.set(relativePath, text);
        const source: Source = {
          id: `git:${relativePath}`,
          package: metadata.name,
          path: relativePath,
          origin: "repository",
          sha256: digest(text),
        };
        sources.push(source);
        const isTest = /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(path);
        const kind = isTest ? "test-file" : "source-file";
        surfaces.push({
          id: `${source.id}#${kind}`,
          source: source.id,
          kind,
          name: relativePath,
          line: 1,
        });
        surfaces.push(
          ...sourceSurfaces(source, text).filter(
            (record) => !isTest || record.kind === "upstream-test",
          ),
        );
      }
    }
    if (published.size) {
      throw new Error(
        `Distribution pins have no corresponding upstream package: ${[...published].join(", ")}`,
      );
    }
  } finally {
    await rm(repository, { recursive: true, force: true });
  }

  const hashes = new Map(sources.map(({ id, sha256 }) => [id, sha256]));
  const adapterPackage = "npm:@better-auth/test-utils/";
  const callbackSources = [
    ...Object.entries(adapterCallbackSources.runnerFiles).map(
      ([path, hash]) => [adapterPackage + path, hash] as const,
    ),
    ...adapterCallbackSources.modules.map(
      ({ runtimePath, runtimeSha256 }) => [adapterPackage + runtimePath, runtimeSha256] as const,
    ),
    ...Object.entries(adapterCallbackSources.dependencyFiles)
      .filter(([specifier]) => specifier !== "vitest")
      .map(([, [path, hash]]) => [`npm:${path}`, hash] as const),
    ...adapterCallbackCases.map(({ source, sourceSha256 }) => [source, sourceSha256] as const),
  ];
  if (
    adapterCallbackSources.version !== upstreamPin.version ||
    adapterCallbackSources.commit !== upstreamPin.commit ||
    callbackSources.some(([id, hash]) => hashes.get(id) !== hash)
  )
    throw new Error("Published adapter factory callback anchors do not match the pinned inventory");
  verifyAdapterCallbackManifest(callbackText);
  for (const { sourceSha256, bindingHash, ...callback } of adapterCallbackCases) {
    surfaces.push({ ...callback, kind: "upstream-test", dynamic: true });
  }

  sources.sort((a, b) => a.id.localeCompare(b.id));
  surfaces.sort((a, b) => a.id.localeCompare(b.id));
  mutations.sort((a, b) => a.id.localeCompare(b.id));
  const seen = new Set<string>();
  const duplicates = surfaces
    .filter((value) => seen.has(value.id) || !seen.add(value.id))
    .map((value) => value.id);

  if (duplicates.length) {
    throw new Error(`Duplicate upstream surface identity: ${duplicates.slice(0, 5).join(", ")}`);
  }

  const identity = {
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    sources,
    surfaces,
    mutations,
    instrumentation: "istanbul-lib-instrument@6.0.3:__compatCoverage+control-flow-v3",
  };
  return {
    schemaVersion: 1,
    version: upstreamPin.version,
    commit: upstreamPin.commit,
    digest: digest(JSON.stringify(identity)),
    sources,
    surfaces,
    mutations,
  };
}

export async function writeInventory(path: string) {
  const inventory = await buildInventory();
  await writeJSON(path, inventory);
  return inventory;
}
