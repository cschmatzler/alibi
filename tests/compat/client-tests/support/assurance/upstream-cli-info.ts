import { posix as path } from "node:path";

import { parse } from "@babel/parser";
import { transform } from "esbuild";

import { readPinnedSourceFile } from "./source";
import { selectedPinnedTests } from "./upstream-tests";

const source = "packages/cli/test/info.test.ts";
const sha256 = "b1b01652a9333e087800d8e9e82dada737af77fc906a17c193bcf24e1694e9f6";

export const cliInfoCases = [
  ...(await selectedPinnedTests(source, sha256, "info command", [
    "should display system information without auth config",
    "reports installed versions for protocol-based dependencies",
    "keeps --json output parseable when --copy fails",
    "prints no tips in a non-interactive run",
    "reports the installed version when config loading fails",
    "should load and sanitize auth configuration",
    "should redact versioned secrets",
    "should detect installed frameworks",
    "should detect database clients",
    "should support custom config path",
    "should sanitize plugin configurations",
    "should handle missing package.json gracefully",
  ])),
  ...(await selectedPinnedTests(
    source,
    sha256,
    ["info command", "secret key shapes"],
    [
      "redacts separator, casing, plural and nested variants in --json output",
      "redacts separator, casing, plural and nested variants in text output",
    ],
  )),
];

const suiteHelpers = ["runInfoCommand", "runInfoTextCommand", "writeInstalledPackage"];
const pluginHelpers = ["secrets", "publicSettings", "runWithPluginOptions"];
const text = await readPinnedSourceFile(source, sha256);
const statements = parse(text, { sourceType: "module", plugins: ["typescript"] }).program.body;
type Statement = (typeof statements)[number];
function exactDeclarations(statements: readonly Statement[], names: readonly string[]) {
  return names.map((name) => {
    const matches = statements.filter(
      (statement) =>
        statement.type === "VariableDeclaration" &&
        statement.kind === "const" &&
        statement.declarations.length === 1 &&
        statement.declarations[0]?.id.type === "Identifier" &&
        statement.declarations[0].id.name === name,
    );
    const [match] = matches;
    if (matches.length !== 1 || match?.start == null || match.end == null) {
      throw new Error(`Missing unique pinned CLI fixture declaration ${name}`);
    }
    return text.slice(match.start, match.end);
  });
}
function describeBody(statements: readonly Statement[], name: string) {
  const matches = statements.flatMap((statement) => {
    const call = statement.type === "ExpressionStatement" ? statement.expression : undefined;
    if (
      call?.type !== "CallExpression" ||
      call.callee.type !== "Identifier" ||
      call.callee.name !== "describe"
    ) {
      return [];
    }
    const [title, body] = call.arguments;
    return title?.type === "StringLiteral" &&
      title.value === name &&
      body?.type === "ArrowFunctionExpression" &&
      body.body.type === "BlockStatement"
      ? [body.body.body]
      : [];
  });
  if (matches.length !== 1) throw new Error(`Missing unique pinned CLI suite ${name}`);
  return matches[0]!;
}
const helpers = await transform(
  `${[
    ...exactDeclarations(statements, suiteHelpers),
    ...exactDeclarations(
      describeBody(describeBody(statements, "info command"), "secret key shapes"),
      pluginHelpers,
    ),
  ].join("\n")}`,
  { loader: "ts", sourcefile: source },
);

export type InfoProbe = { argv: string[]; files: [string, string][]; withoutClipboard: boolean };
export type InfoObservation = { code: number; stdout: string; stderr: string };

/** Record the pinned callback's workspace and command at its actual subprocess boundary. */
export function cliInfoBindings(observe: (probe: InfoProbe) => Promise<InfoObservation>) {
  const tmpDir = "/pinned-project";
  const cliPath = "/pinned-cli";
  const files = new Map<string, string>();
  function workspacePath(file: string) {
    if (!file.startsWith(`${tmpDir}/`) || path.normalize(file) !== file) {
      throw new Error(`Pinned CLI case used an unknown workspace path ${file}`);
    }
    return file.slice(tmpDir.length + 1);
  }
  const fs = {
    async mkdir(file: string) {
      workspacePath(file);
    },
    async writeFile(file: string, value: string) {
      files.set(workspacePath(file), value);
    },
  };
  async function execFileAsync(
    program: string,
    [entry, command, ...argv]: string[],
    options: { cwd: string; env?: NodeJS.ProcessEnv },
  ) {
    if (
      program !== process.execPath ||
      entry !== cliPath ||
      command !== "info" ||
      options.cwd !== tmpDir
    ) {
      throw new Error("Unrecognized pinned CLI process invocation");
    }
    const result = await observe({
      argv,
      files: [...files].sort(),
      withoutClipboard: options.env?.PATH === "",
    });
    if (result.code !== 0) {
      throw new Error(`Pinned CLI info exited ${result.code}\n${result.stderr}`);
    }
    return result;
  }
  const input = { fs, path, tmpDir, cliPath, execFileAsync };
  const names = [...suiteHelpers, ...pluginHelpers];
  const bind = new Function(
    ...Object.keys(input),
    `${helpers.code}\nreturn { ${names.join(", ")} };`,
  );
  return { ...input, ...(bind(...Object.values(input)) as Record<string, unknown>) };
}
