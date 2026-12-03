import { createRequire } from "node:module";

import { parse } from "@babel/parser";
import type { NodePath } from "@babel/traverse";
import type { NumericLiteral, VariableDeclaration } from "@babel/types";
import { fromMap, toDecodedMap } from "@jridgewell/gen-mapping";

import publishMaps from "../../../fixtures/adapter-publish-source-maps.json" with { type: "json" };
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

function canonical(node: unknown, rewrites?: ReadonlyMap<object, object | null>): unknown {
  if (Array.isArray(node)) {
    return node.flatMap((item) =>
      rewrites?.get(item) === null ? [] : [canonical(item, rewrites)],
    );
  }
  if (!node || typeof node !== "object") return node;
  const replacement = rewrites?.get(node);
  if (replacement) return canonical(replacement, rewrites);
  const fields = node as Record<string, unknown>;
  if (typeof fields.type === "string" && erasedExpressions.has(fields.type)) {
    return canonical(fields.expression, rewrites);
  }
  return Object.fromEntries(
    Object.entries(fields)
      .filter(([key, value]) => !syntaxMetadata.has(key) && value != null)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, value]) => [key, canonical(value, rewrites)]),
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

function firstEvaluationInStatement(use: NodePath, statement: NodePath): boolean {
  for (
    let child = use, parent = child.parentPath;
    parent;
    child = parent, parent = child.parentPath
  ) {
    if (parent === statement) {
      return (
        (parent.isExpressionStatement() && child.key === "expression") ||
        (parent.isIfStatement() && child.key === "test") ||
        (parent.isVariableDeclaration({ kind: "const" }) && child.key === 0)
      );
    }
    if (
      !(
        (parent.isVariableDeclarator() && child.key === "init") ||
        ((parent.isMemberExpression() || parent.isOptionalMemberExpression()) &&
          child.key === "object") ||
        (parent.isCallExpression() && child.key === "callee") ||
        (parent.isBinaryExpression() && child.key === "left") ||
        (erasedExpressions.has(parent.node.type) && child.key === "expression")
      )
    )
      return false;
  }
  return false;
}

function inlineAdjacentCall(
  declaration: NodePath<VariableDeclaration>,
  rewrites: Map<object, object | null>,
) {
  if (
    declaration.node.kind !== "const" ||
    declaration.listKey !== "body" ||
    !declaration.parentPath.isBlockStatement() ||
    declaration.node.declarations.length !== 1
  )
    return;
  const [declarator] = declaration.get("declarations");
  const id = declarator!.get("id");
  const init = declarator!.get("init");
  // Both initializers yield a value, including in callee position. Inlining a
  // bare member there could change the receiver, or a bare eval the call kind.
  if (
    !id.isIdentifier() ||
    !(
      init.isCallExpression() ||
      (init.isAwaitExpression() && init.get("argument").isCallExpression())
    )
  )
    return;

  const binding = id.scope.getBinding(id.node.name);
  if (!binding?.constant || binding.path !== declarator) return;
  const [use, secondUse] = binding.referencePaths;
  if (!use || secondUse) return;
  const next = declaration.getSibling(Number(declaration.key) + 1);
  // The spine has no scopes, earlier operand, property lookup, or suspension
  // before the use. It keeps all the initializer's lexical resolutions intact.
  if (use.scope !== init.scope || !firstEvaluationInStatement(use, next)) return;
  rewrites.set(declaration.node, null);
  rewrites.set(use.node, init.node);
}

function exactIntegerLiteral(path: NodePath): NumericLiteral | undefined {
  // Babel stores a rounded Number for literals. Require integer source syntax
  // as well, so a rounded fractional spelling cannot enter the proof.
  if (
    path.isNumericLiteral() &&
    typeof path.node.extra?.raw === "string" &&
    /^(?:0|[1-9][0-9]*)$/.test(path.node.extra.raw) &&
    Number.isSafeInteger(path.node.value)
  )
    return path.node;
}

function substituteIntegerConstant(
  declaration: NodePath<VariableDeclaration>,
  callback: NodePath,
  rewrites: Map<object, NumericLiteral | null>,
) {
  const body = declaration.parentPath;
  if (
    declaration.node.kind !== "const" ||
    declaration.listKey !== "body" ||
    !body.isBlockStatement() ||
    body.parentPath !== callback ||
    declaration.node.declarations.length !== 1
  )
    return;
  const [declarator] = declaration.get("declarations");
  const id = declarator!.get("id");
  const init = declarator!.get("init");
  if (!id.isIdentifier() || !init.isNumericLiteral()) return;
  const literal = exactIntegerLiteral(init);
  if (!literal) return;

  const binding = id.scope.getBinding(id.node.name);
  if (!binding?.constant || binding.path !== declarator || !binding.referencePaths.length) return;
  for (const use of binding.referencePaths) {
    const parent = use.parentPath;
    if (
      use.scope !== declaration.scope ||
      !parent ||
      !(
        (parent.isCallExpression() && use.listKey === "arguments") ||
        (parent.isBinaryExpression({ operator: "-" }) &&
          (use.key === "left" || use.key === "right"))
      )
    )
      return;

    // Every use must be reached through a later direct statement of this body.
    // Its binding has already initialized, even across a call or suspension.
    let statement = use;
    while (statement.parentPath && statement.parentPath !== body) statement = statement.parentPath;
    if (statement.parentPath !== body || Number(statement.key) <= Number(declaration.key)) return;
  }
  rewrites.set(declaration.node, null);
  for (const use of binding.referencePaths) rewrites.set(use.node, literal);
}

export function adapterCallbackProofs(callback: NodePath, factory: NodePath) {
  const identities = new Set<string>();
  const rewrites = new Map<object, object | null>();
  const inlined = new Map<object, object | null>();
  const integers = new Map<object, NumericLiteral | null>();
  let usesEval = false;
  let hasInexactLiteral = false;
  callback.traverse({
    VariableDeclaration(path) {
      inlineAdjacentCall(path, inlined);
      substituteIntegerConstant(path, callback, integers);
    },
    NumericLiteral(path) {
      if (!exactIntegerLiteral(path)) hasInexactLiteral = true;
    },
    BinaryExpression: {
      exit(path) {
        if (path.node.operator !== "-") return;
        const [left, right] = [path.get("left"), path.get("right")].map(
          (operand) => integers.get(operand.node) ?? exactIntegerLiteral(operand),
        );
        if (!left || !right) return;
        const value = left.value - right.value;
        if (value >= 0 && Number.isSafeInteger(value)) {
          integers.set(path.node, { type: "NumericLiteral", value });
        }
      },
    },
    "TSTypeAliasDeclaration|TSInterfaceDeclaration"(path) {
      if (path.listKey === "body" && path.parentPath?.isBlockStatement()) {
        rewrites.set(path.node, null);
      }
    },
    BlockStatement(path) {
      const { body, directives } = path.node;
      if (body.length !== 1 || body[0]?.type !== "ExpressionStatement" || directives.length) return;
      const parent = path.parentPath;
      const branch =
        parent?.isIfStatement() && (path.key === "consequent" || path.key === "alternate");
      const loop = parent?.isLoop() && path.key === "body";
      if (branch || loop) rewrites.set(path.node, body[0]);
    },
    ObjectProperty(path) {
      const { computed, key, shorthand, value } = path.node;
      if (
        shorthand &&
        !computed &&
        path.parentPath?.isObjectExpression() &&
        key.type === "Identifier" &&
        value.type === "Identifier" &&
        key.name === value.name &&
        key.name !== "__proto__"
      ) {
        rewrites.set(path.node, { ...path.node, shorthand: false });
      }
    },
    ReferencedIdentifier(path) {
      if (isErasedReference(path, callback)) return;
      const name = path.node.name;
      if (name === "eval") usesEval = true;
      const binding = path.scope.getBinding(name);
      if (!binding) {
        identities.add(`global:${name}`);
        if (name === "undefined") {
          rewrites.set(path.node, {
            type: "UnaryExpression",
            operator: "void",
            prefix: true,
            argument: { type: "NumericLiteral", value: 0 },
          });
        }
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
  const refs = [...identities].sort();
  if (refs.some((ref) => ref.startsWith("external:"))) {
    return { exact: null, normalized: null, inlined: null, integers: null };
  }
  const runtimeRefs = refs.filter((ref) => ref !== "global:undefined");
  return {
    exact: digest(JSON.stringify([canonical(callback.node), refs])),
    normalized: usesEval
      ? null
      : digest(JSON.stringify([canonical(callback.node, rewrites), runtimeRefs])),
    inlined: usesEval
      ? null
      : digest(
          JSON.stringify([
            "adjacent-single-use-call",
            canonical(callback.node, new Map([...rewrites, ...inlined])),
            runtimeRefs,
          ]),
        ),
    integers:
      usesEval || hasInexactLiteral
        ? null
        : digest(
            JSON.stringify([
              "exact-nonnegative-integer-subtraction",
              canonical(callback.node, new Map<object, object | null>([...rewrites, ...integers])),
              runtimeRefs,
            ]),
          ),
  };
}

export function matchAdapterCallbackProof(
  left: ReturnType<typeof adapterCallbackProofs>,
  right: ReturnType<typeof adapterCallbackProofs>,
) {
  // Keep the original proof hash for callbacks that already match exactly.
  if (left.exact && left.exact === right.exact) return left.exact;
  if (left.normalized && left.normalized === right.normalized) return left.normalized;
  if (left.inlined && left.inlined === right.inlined) return left.inlined;
  return left.integers === right.integers ? left.integers : null;
}

type Span = readonly [start: number, end: number];

/** Match both callback boundaries and require every emitted anchor to stay inside its authored body. */
export function matchesAdapterPublishSpan(
  mappings: string,
  source: string,
  runtime: string,
  sourceSpan: Span,
  runtimeSpan: Span,
) {
  const decoded = toDecodedMap(
    fromMap({ version: 3, sources: ["pinned-source"], names: [], mappings }),
  ).mappings;
  const lineStarts = (text: string) => [
    0,
    ...[...text.matchAll(/\n/g)].map((hit) => hit.index + 1),
  ];
  const sourceLines = lineStarts(source);
  const runtimeLines = lineStarts(runtime);
  const offset = (lines: number[], length: number, line: number, column: number) => {
    const start = lines[line];
    if (start === undefined || column < 0 || start + column >= (lines[line + 1] ?? length)) {
      return;
    }
    return start + column;
  };
  const anchors: [number, number][] = [];
  for (const [line, segments] of decoded.entries()) {
    for (const segment of segments) {
      const generated = offset(runtimeLines, runtime.length, line, segment[0]);
      if (generated === undefined) return false;
      if (generated < runtimeSpan[0] || generated >= runtimeSpan[1]) continue;
      if (segment.length < 4 || segment[1] !== 0) return false;
      const authored = offset(sourceLines, source.length, segment[2]!, segment[3]!);
      if (authored === undefined || authored < sourceSpan[0] || authored >= sourceSpan[1]) {
        return false;
      }
      anchors.push([generated, authored]);
    }
  }
  const first = anchors[0];
  const last = anchors.at(-1);
  return (
    first?.[0] === runtimeSpan[0] &&
    first[1] === sourceSpan[0] &&
    last?.[0] === runtimeSpan[1] - 1 &&
    last[1] === sourceSpan[1] - 1
  );
}

type CallbackRow = {
  start: number;
  end: number;
  line: number;
  proofs: ReturnType<typeof adapterCallbackProofs>;
};

function findFactories(text: string, types: boolean) {
  const tree = parse(text, { sourceType: "module", plugins: types ? ["typescript"] : [] });
  const result = new Map<
    string,
    {
      object: [number, number];
      params: string;
      rows: Map<string, CallbackRow>;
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

        const rows = new Map<string, CallbackRow>();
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
          rows.set(key, {
            start: callback.node.start!,
            end: callback.node.end!,
            line: callback.node.loc!.start.line,
            proofs: adapterCallbackProofs(callback, fn),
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

/** Recheck the manifest against the pinned source, runtime, and reproduced publish maps. */
export function verifyAdapterCallbackManifest(textByPath: ReadonlyMap<string, string>) {
  if (
    publishMaps.sourceCommit !== adapterCallbackSources.commit ||
    publishMaps.packageVersion !== adapterCallbackSources.version
  ) {
    throw new Error("Adapter publish maps target a different pin");
  }
  const maps = new Map(Object.entries(publishMaps.modules));
  for (const { sourcePath, runtimePath, groups, imports } of adapterCallbackSources.modules) {
    const source = textByPath.get(sourcePath);
    const runtime = textByPath.get(runtimePath);
    if (!source || !runtime) throw new Error(`Missing pinned adapter files for ${sourcePath}`);
    const map = maps.get(sourcePath);
    if (
      map &&
      (map.runtimePath !== runtimePath ||
        map.sourceSha256 !== digest(source) ||
        map.runtimeSha256 !== digest(runtime))
    ) {
      throw new Error(`Adapter publish map does not match the pinned files: ${sourcePath}`);
    }
    maps.delete(sourcePath);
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
          digest(runtime.slice(rStart, rEnd)) !== runtimeHash
        ) {
          throw new Error(`Adapter callback identity changed: ${factory} > ${key}`);
        }
        let binding = matchAdapterCallbackProof(sourceCase.proofs, runtimeCase.proofs);
        if (
          !binding &&
          map &&
          matchesAdapterPublishSpan(map.mappings, source, runtime, [start, end], [rStart, rEnd])
        ) {
          binding = digest(
            JSON.stringify([
              "adapter-reproduced-publish-map-v1",
              sourcePath,
              runtimePath,
              map.sourceSha256,
              map.runtimeSha256,
              map.mappings,
              key,
              start,
              end,
              rStart,
              rEnd,
            ]),
          );
        }
        if (binding !== proof) {
          throw new Error(`Adapter callback binding changed: ${factory} > ${key}`);
        }
      }
    }
  }
  if (maps.size) throw new Error("Unexpected adapter publish map module");
}
