import { posix as path } from "node:path";

import { selectedPinnedTests } from "./upstream-tests";

const source = "packages/cli/test/get-config.test.ts";
const sha256 = "d4abdad0d335d263016c6e2407009d598b35dfbfdf189647cd57e6b522232408";

export const cliConfigCases = await selectedPinnedTests(source, sha256, "getConfig", [
  "resolves a --config path without an extension",
  "should resolve resolver type alias",
  "should resolve direct alias",
  "should resolve resolver type alias with relative path",
  "should resolve direct alias with relative path",
  "should resolve with relative import",
  "should resolve js config",
  "should handle missing referenced tsconfig files gracefully",
  "should handle circular references in tsconfig files",
  "should resolve direct tsconfig file references",
  "should handle mixed directory and file references",
  "should resolve SvelteKit $lib/server imports correctly",
  "should resolve export default with inline betterAuth call",
  "should resolve export default { auth }",
  "should resolve named + default exports of the same auth instance via auto-detect",
  "should load configs importing cloudflare workers",
  "should load configs importing cloudflare class and proxy exports",
  "should resolve path aliases from extended tsconfig",
  "should resolve path aliases from chained extends",
  "should resolve extended tsconfig paths relative to the extended file's directory",
  "should let child paths override parent paths from extends",
]);

export const tmpdirConfigCases = (
  await Promise.all([
    selectedPinnedTests(
      source,
      sha256,
      "tsconfig paths resolution (user-reported scenarios)",
      [
        "resolves $lib imports in an extends setup with default and namespace forms",
        "resolves $lib imports when SvelteKit lives in a monorepo subdirectory",
        "resolves mid-path wildcard substitutions across multiple sibling packages",
        "captures multi-segment star when the import specifier spans `/`",
        "picks the first substitution candidate in declaration order when multiple exist",
        "falls through to the next substitution when the first does not exist on disk",
        "rewrites aliased specifiers across import, re-export, and dynamic import AST nodes",
        "resolves aliased files ending in $ext",
      ],
      { tmpdirFixture: true },
    ),
    selectedPinnedTests(
      source,
      sha256,
      "SvelteKit virtual modules and Vite asset imports (user-reported scenarios)",
      [
        "resolves $app/environment imports in a SvelteKit project",
        "resolves the $app/env alias surface",
        "resolves the full $app/paths and $app/server export surface",
        "resolves $app/stores with store-shaped exports",
        "resolves Vite ?inline query imports reached through a custom kit.alias",
        "resolves Vite ?raw query imports of a relative asset",
        "resolves plain asset and side-effect stylesheet imports",
        "filters $env/dynamic by public/private prefix",
        "resolves arbitrary $app/env/private and $app/env/public imports",
        "resolves Vite ?worker and .wasm?init imports",
      ],
      { tmpdirFixture: true },
    ),
  ])
).flat();

export const cliConfigDiagnosticCases = await selectedPinnedTests(source, sha256, "getConfig", [
  "names a --config file that does not exist",
  "shows where the config threw without the CLI stack",
  "should error with invalid alias",
  "should not silently stub an unrelated missing relative import",
  "should not stub a missing bare package import even if its specifier matches the output basename",
  "should remove the placeholder file it created if the retry fails for an unrelated reason",
]);

export type CliConfigProbe = {
  argv: string[];
  files: [string, string][];
  withoutClipboard: false;
  directory?: string;
  directories?: string[];
  command?: "generate";
  environment?: [string, string][];
};

export function cliConfigBindings(
  observe: (probe: CliConfigProbe) => Promise<{ config: unknown; error?: string }>,
  diagnostic?: {
    console: { error: (message: string) => void };
    exists: (file: string, when: "before" | "after") => boolean;
  },
  resetBetweenRows = false,
) {
  const tmpDir = "/pinned-project";
  const files = new Map<string, string>();
  const directories = new Set<string>();
  const environment = new Map<string, string>();
  let observed = false;
  function workspacePath(file: string) {
    if (file === tmpDir) return "";
    if (!file.startsWith(`${tmpDir}/`) || path.normalize(file) !== file) {
      throw new Error(`Pinned getConfig case used an unknown workspace path ${file}`);
    }
    return file.slice(tmpDir.length + 1);
  }
  return {
    tmpDir,
    path,
    vi: {
      stubEnv(name: string, value: string) {
        environment.set(name, value);
      },
    },
    ...(diagnostic && {
      console: diagnostic.console,
      existsSync: (file: string) =>
        diagnostic.exists(workspacePath(file), observed ? "after" : "before"),
    }),
    fs: {
      async mkdir(file: string) {
        const directory = workspacePath(file);
        if (directory) directories.add(directory);
      },
      async writeFile(file: string, value: string) {
        const name = workspacePath(file);
        if (!name) throw new Error("Cannot write the fixture workspace as a file");
        files.set(name, value);
      },
    },
    async getConfig(options: {
      cwd: string;
      configPath?: string;
      outputPath?: string;
      shouldThrowOnError?: boolean;
    }) {
      const directory = workspacePath(options.cwd);
      const argv = diagnostic ? ["--yes"] : ["--json"];
      if (options.configPath !== undefined) argv.push("--config", options.configPath);
      if (options.outputPath !== undefined) {
        if (!diagnostic) {
          throw new Error("The info command does not accept a generator output path");
        }
        argv.push("--output", workspacePath(options.outputPath));
      }
      const result = await observe({
        argv,
        files: [...files].sort(),
        withoutClipboard: false,
        ...(directory && { directory }),
        ...(directories.size && { directories: [...directories].sort() }),
        ...(diagnostic && { command: "generate" }),
        ...(environment.size && { environment: [...environment].sort() }),
      });
      if (resetBetweenRows) {
        files.clear();
        directories.clear();
        environment.clear();
      }
      observed = true;
      if (diagnostic && result.error !== undefined) {
        const message = result.error
          .replaceAll("<workspace>/project", tmpDir)
          .replace(/\r?\n$/, "");
        if (!options.shouldThrowOnError) diagnostic.console.error(message);
        throw new Error(message);
      }
      if (result.error !== undefined && options.shouldThrowOnError) {
        throw new Error(result.error);
      }
      // These cases assert successful loads and JSON-valued fields. The info
      // command exposes those fields from the actual loader in its config report.
      return result.config;
    },
  };
}
