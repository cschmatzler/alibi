import { parse } from "@babel/parser";
import { transform } from "esbuild";

import { readPinnedSourceFile } from "./source";
import { selectedPinnedTests } from "./upstream-tests";

const source = "packages/cli/test/generate.test.ts";
const sha256 = "297b9cd632d406a67be4232245fa29987fe713d455a4330ec653f94de508ec9f";
const mock = "--adapter flag support (mock adapter)";
const dialect = "--dialect flag support";

export const cliGenerateCases = [
  ...(await selectedPinnedTests(source, sha256, mock, [
    "should generate prisma schema with mock adapter",
    "should generate drizzle schema with mock adapter and provider",
    "should throw error when generating drizzle schema without provider",
    "should route to correct generator using generateSchema with mock prisma adapter",
    "should route to correct generator using generateSchema with mock drizzle adapter",
    "should throw error for unsupported adapter id",
    "should generate prisma schema with mock adapter and usePlural option",
    "should generate drizzle schema with mock adapter and usePlural option",
  ])),
  ...(await selectedPinnedTests(source, sha256, dialect, [
    "should map postgresql dialect to pg provider for drizzle",
    "should map mysql dialect to mysql provider for drizzle",
    "should map sqlite dialect to sqlite provider for drizzle",
    "should use postgresql dialect directly for prisma",
    "should use mysql dialect directly for prisma",
    "should use sqlite dialect directly for prisma",
    "should use mongodb dialect directly for prisma",
    "should work with generateSchema routing for drizzle with dialect",
    "should work with generateSchema routing for prisma with dialect",
    "should not emit drizzle tables with disableMigration",
    "should not emit drizzle relations when a rendered model name references disabled migrations",
  ])),
];

const text = await readPinnedSourceFile(source, sha256);
const body = parse(text, { sourceType: "module", plugins: ["typescript"] }).program.body;
function declaration(suite: string, name: string) {
  const matches = body.flatMap((statement) => {
    const call = statement.type === "ExpressionStatement" ? statement.expression : undefined;
    if (
      call?.type !== "CallExpression" ||
      call.callee.type !== "Identifier" ||
      call.callee.name !== "describe"
    )
      return [];
    const [title, callback] = call.arguments;
    if (
      title?.type !== "StringLiteral" ||
      title.value !== suite ||
      callback?.type !== "ArrowFunctionExpression" ||
      callback.body.type !== "BlockStatement"
    )
      return [];
    return callback.body.body.filter(
      (entry) =>
        (entry.type === "FunctionDeclaration" && entry.id?.name === name) ||
        (entry.type === "VariableDeclaration" &&
          entry.declarations.length === 1 &&
          entry.declarations[0]?.id.type === "Identifier" &&
          entry.declarations[0].id.name === name),
    );
  });
  const [entry] = matches;
  if (matches.length !== 1 || entry?.start == null || entry.end == null) {
    throw new Error(`Missing unique pinned generator fixture ${name}`);
  }
  return text.slice(entry.start, entry.end);
}

type Adapter = { id: string; options: Record<string, unknown> };
const helpers = [
  "createMockAdapter",
  "createMockAdapterWithDialect",
  "pluginWithDisabledMigration",
] as const;
const { code } = await transform(
  [
    declaration(mock, helpers[0]),
    declaration(dialect, helpers[1]),
    declaration(dialect, helpers[2]),
  ].join("\n"),
  { loader: "ts", sourcefile: source },
);

const authored = new Function(`"use strict"; ${code}\nreturn { ${helpers.join(", ")} };`)() as {
  createMockAdapter(id: string, provider?: string): Adapter;
  createMockAdapterWithDialect(id: string, dialect?: string): Adapter;
  pluginWithDisabledMigration(): unknown;
};

type Generator = "prisma" | "drizzle" | "dispatch";
export type GenerateProbe = {
  generator: Generator;
  file: string;
  adapter: Adapter;
  plugins: unknown[];
  dialect?: string;
};
type GenerateReceipt = {
  status: number;
  diagnostic: string;
  output: { fileName: string; code: string } | null;
};

export function cliGenerateBindings(observe: (probe: GenerateProbe) => Promise<GenerateReceipt>) {
  const dialects = new WeakMap<Adapter, string>();
  // The runner instantiates these installed plugin factories in the project.
  const shippedPlugins = new Map([
    [Symbol("twoFactor"), "twoFactor"],
    [Symbol("username"), "username"],
  ]);
  const [twoFactor, username] = shippedPlugins.keys();
  type Input = {
    adapter: Adapter;
    file: string;
    options: { database: object; plugins: unknown[] };
  };
  async function generate(generator: Generator, { adapter, file, options }: Input) {
    if (
      Object.keys(options).sort().join() !== "database,plugins" ||
      Object.keys(options.database).length ||
      (generator !== "dispatch" && generator !== adapter.id)
    ) {
      throw new Error("Unrecognized pinned generator configuration");
    }
    const selectedDialect = dialects.get(adapter);
    const result = await observe({
      generator,
      file,
      adapter: { id: adapter.id, options: adapter.options },
      plugins: options.plugins.map((plugin) => {
        if (typeof plugin === "symbol") {
          const factory = shippedPlugins.get(plugin);
          if (!factory) throw new Error("Unknown pinned plugin factory");
          return { factory };
        }
        return { definition: plugin };
      }),
      ...(selectedDialect !== undefined && { dialect: selectedDialect }),
    });
    if (result.status !== 0) throw new Error(result.diagnostic);
    if (!result.output) throw new Error("The generation command did not write a schema");
    return result.output;
  }
  return {
    ...authored,
    createMockAdapterWithDialect(id: string, value: string) {
      const adapter = authored.createMockAdapterWithDialect(id, value);
      dialects.set(adapter, value);
      return adapter;
    },
    twoFactor: () => twoFactor,
    username: () => username,
    generateSchema: (input: Input) => generate("dispatch", input),
    generatePrismaSchema: (input: Input) => generate("prisma", input),
    generateDrizzleSchema: (input: Input) => generate("drizzle", input),
  };
}
