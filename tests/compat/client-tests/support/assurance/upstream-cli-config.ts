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

export type CliConfigProbe = {
  argv: string[];
  files: [string, string][];
  withoutClipboard: false;
  directory?: string;
  directories?: string[];
};

export function cliConfigBindings(
  observe: (probe: CliConfigProbe) => Promise<{ config: unknown; error?: string }>,
) {
  const tmpDir = "/pinned-project";
  const files = new Map<string, string>();
  const directories = new Set<string>();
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
    async getConfig(options: { cwd: string; configPath?: string; shouldThrowOnError?: boolean }) {
      const directory = workspacePath(options.cwd);
      const argv =
        options.configPath === undefined ? ["--json"] : ["--json", "--config", options.configPath];
      const result = await observe({
        argv,
        files: [...files].sort(),
        withoutClipboard: false,
        ...(directory && { directory }),
        ...(directories.size && { directories: [...directories].sort() }),
      });
      if (result.error !== undefined && options.shouldThrowOnError) {
        throw new Error(result.error);
      }
      // These cases assert successful loads and JSON-valued fields. The info
      // command exposes those fields from the actual loader in its config report.
      return result.config;
    },
  };
}
