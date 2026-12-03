import { createRequire } from "node:module";

import { parse } from "@babel/parser";
import type { NodePath } from "@babel/traverse";

import { adapterCallbackSources } from "../../../reference-server/fixtures/adapter-callbacks";
import { digest } from "./common";

const require = createRequire(import.meta.url);
const { default: traverse } = require("@babel/traverse") as typeof import("@babel/traverse");

const syntaxMetadata = new Set([
  "start",
  "end",
  "loc",
  "extra",
  "comments",
  "leadingComments",
  "trailingComments",
  "innerComments",
  "typeAnnotation",
  "typeParameters",
  "typeArguments",
  "returnType",
]);
const erasedExpressions = new Set([
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
]);

function canonical(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(canonical);
  if (!node || typeof node !== "object") return node;
  const fields = node as Record<string, unknown>;
  if (typeof fields.type === "string" && erasedExpressions.has(fields.type)) {
    return canonical(fields.expression);
  }
  return Object.fromEntries(
    Object.entries(fields)
      .filter(([key, value]) => !syntaxMetadata.has(key) && value != null)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, value]) => [key, canonical(value)]),
  );
}

function isErasedReference(path: NodePath, boundary: NodePath) {
  for (
    let child = path, parent = child.parentPath;
    parent && parent !== boundary;
    child = parent, parent = child.parentPath
  ) {
    if (
      parent.node.type.startsWith("TS") &&
      !(child.key === "expression" && erasedExpressions.has(parent.node.type))
    )
      return true;
  }
  return false;
}

function bindings(callback: NodePath, factory: NodePath) {
  const identities = new Set<string>();
  callback.traverse({
    ReferencedIdentifier(path) {
      if (isErasedReference(path, callback)) return;
      const name = path.node.name;
      const binding = path.scope.getBinding(name);
      if (!binding) {
        identities.add(`global:${name}`);
        return;
      }
      if (
        binding.identifier.start! >= callback.node.start! &&
        binding.identifier.end! <= callback.node.end!
      )
        return;
      const imported = binding.path.findParent((part) => part.isImportDeclaration());
      if (imported?.isImportDeclaration() && binding.path.isImportSpecifier()) {
        const exported = binding.path.node.imported;
        identities.add(
          `import:${name}:${imported.node.source.value}:${exported.type === "Identifier" ? exported.name : exported.value}`,
        );
      } else if (binding.kind === "param" && binding.scope.path === factory) {
        identities.add(`factory-param:${name}`);
      } else {
        identities.add(`external:${name}`);
      }
    },
  });
  return [...identities].sort();
}

function findFactories(text: string, types: boolean) {
  const tree = parse(text, { sourceType: "module", plugins: types ? ["typescript"] : [] });
  const result = new Map<
    string,
    {
      object: [number, number];
      params: string;
      rows: Map<string, { start: number; end: number; line: number; proof: string | null }>;
    }
  >();
  traverse(tree, {
    Program(program) {
      for (const [factory, declared] of Object.entries(program.scope.bindings)) {
        if (!declared.path.isVariableDeclarator()) continue;
        const init = declared.path.get("init");
        const fn =
          factory === "getNormalTestSuiteTests"
            ? init
            : init.isCallExpression() &&
                init.get("callee").isIdentifier({ name: "createTestSuite" })
              ? init.get("arguments")[2]
              : undefined;
        if (!fn?.isArrowFunctionExpression()) continue;

        if (factory !== "getNormalTestSuiteTests") {
          const runner = program.scope.getBinding("createTestSuite")?.path;
          const imported = runner?.parentPath;
          if (
            !runner?.isImportSpecifier() ||
            !runner.get("imported").isIdentifier({ name: "createTestSuite" }) ||
            !imported?.isImportDeclaration() ||
            imported.node.source.value !==
              (types ? "../create-test-suite" : "../create-test-suite.mjs")
          )
            throw new Error(`Unexpected adapter factory binding for ${factory}`);
        }
        const body = fn.get("body");
        const last = body.isBlockStatement() ? body.get("body").at(-1) : undefined;
        const object = last?.isReturnStatement() ? last.get("argument") : body;
        if (!object.isObjectExpression()) throw new Error(`Unexpected adapter factory: ${factory}`);

        const rows = new Map<
          string,
          { start: number; end: number; line: number; proof: string | null }
        >();
        for (const property of object.get("properties")) {
          if (property.isSpreadElement()) continue;
          if (!property.isObjectProperty() || property.node.computed) {
            throw new Error(`Unexpected adapter callback property in ${factory}`);
          }
          const title = property.get("key");
          if (!title.isStringLiteral()) throw new Error(`Missing literal case key in ${factory}`);
          const key = title.node.value;
          const value = property.get("value");
          const nested = value.isObjectExpression()
            ? value
                .get("properties")
                .find(
                  (entry) =>
                    entry.isObjectProperty() &&
                    !entry.node.computed &&
                    entry.get("key").isIdentifier({ name: "test" }),
                )
            : undefined;
          const callback = nested?.isObjectProperty() ? nested.get("value") : value;
          if (!callback.isArrowFunctionExpression() || rows.has(key)) {
            throw new Error(`Ambiguous adapter callback: ${factory} > ${key}`);
          }
          const refs = bindings(callback, fn);
          rows.set(key, {
            start: callback.node.start!,
            end: callback.node.end!,
            line: callback.node.loc!.start.line,
            proof: refs.some((ref) => ref.startsWith("external:"))
              ? null
              : digest(JSON.stringify([canonical(callback.node), refs])),
          });
        }
        // TypeScript's optional marker on a factory parameter is erased.
        const params = JSON.stringify(
          fn.node.params.map((node) => {
            const param: Record<string, unknown> = { ...node };
            delete param.optional;
            return canonical(param);
          }),
        );
        result.set(factory, { object: [object.node.start!, object.node.end!], params, rows });
      }
    },
  });
  return result;
}

/** Recheck the manifest using only the independently authenticated source and runtime files. */
export function verifyAdapterCallbackManifest(textByPath: ReadonlyMap<string, string>) {
  for (const { sourcePath, runtimePath, groups, imports } of adapterCallbackSources.modules) {
    const source = textByPath.get(sourcePath);
    const runtime = textByPath.get(runtimePath);
    if (!source || !runtime) throw new Error(`Missing pinned adapter files for ${sourcePath}`);
    const sourceFactories = findFactories(source, true);
    const runtimeFactories = findFactories(runtime, false);
    const runtimeImports = parse(runtime, { sourceType: "module" }).program.body.flatMap(
      (statement) => (statement.type === "ImportDeclaration" ? [statement.source.value] : []),
    );
    if (
      JSON.stringify(runtimeImports) !== JSON.stringify(imports) ||
      sourceFactories.size !== groups.length ||
      runtimeFactories.size !== groups.length
    )
      throw new Error(`Adapter factory or import roster changed: ${sourcePath}`);

    for (const { factory, object, cases } of groups) {
      const left = sourceFactories.get(factory);
      const right = runtimeFactories.get(factory);
      if (
        !left ||
        !right ||
        left.params !== right.params ||
        JSON.stringify(right.object) !== JSON.stringify(object) ||
        left.rows.size !== cases.length ||
        right.rows.size !== cases.length
      )
        throw new Error(`Adapter factory shape changed: ${factory}`);
      for (const [key, start, end, line, sourceHash, rStart, rEnd, runtimeHash, proof] of cases) {
        const sourceCase = left.rows.get(key);
        const runtimeCase = right.rows.get(key);
        if (
          sourceCase?.start !== start ||
          sourceCase?.end !== end ||
          sourceCase?.line !== line ||
          runtimeCase?.start !== rStart ||
          runtimeCase?.end !== rEnd ||
          digest(source.slice(start, end)) !== sourceHash ||
          digest(runtime.slice(rStart, rEnd)) !== runtimeHash ||
          (sourceCase?.proof === runtimeCase?.proof ? sourceCase?.proof : null) !== proof
        )
          throw new Error(`Adapter callback identity changed: ${factory} > ${key}`);
      }
    }
  }
}
