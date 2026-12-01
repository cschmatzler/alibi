import { execFile, execFileSync } from "node:child_process";
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";
import { withReleaseSource } from "./release-render-fixture";

const execute = promisify(execFile);

export async function releaseCollectionFixture() {
  return withReleaseSource(async (checkout) => {
    const workspace = join(checkout, "release-collection");
    await mkdir(workspace);
    execFileSync("git", ["init", "--quiet", "--object-format=sha1", "--initial-branch=main", workspace]);
    execFileSync("git", ["fast-import", "--quiet"], {
      cwd: workspace,
      input: await readFile(new URL("../../fixtures/release-collection.fast-import", import.meta.url)),
    });
    const program = join(checkout, "packages/release-tooling/src/commands/release-notes.ts");
    const cases = [
      { name: "stable", version: "1.7.29", branch: "main", commitRef: "stable", sha: "beta" },
      { name: "beta", version: "1.8.0-beta.2", commitRef: "beta", dryRun: true },
      { name: "cherry", version: "1.7.30", sha: "cherry" },
      { name: "empty", version: "1.7.31", commitRef: "empty" },
    ];
    const results = [];
    for (const { name, version, branch, commitRef, sha, dryRun } of cases) {
      const output = join(workspace, `actions-${name}`);
      await writeFile(output, "");
      const args = [program, "collect", "--version", version];
      if (branch) args.push("--branch", branch);
      if (commitRef) args.push("--commit-ref", commitRef);
      if (dryRun) args.push("--dry-run");
      const result = await collectCliExit(execute(process.execPath, args, {
        cwd: workspace,
        env: {
          PATH: process.env.PATH,
          NO_COLOR: "1",
          GITHUB_REPOSITORY: "better-auth/better-auth",
          GITHUB_WORKSPACE: workspace,
          GITHUB_OUTPUT: output,
          GITHUB_SHA: sha,
        },
        timeout: 10_000,
      }));
      const artifact = (kind: string, extension: string) =>
        readFile(join(workspace, `.release-notes-${kind}-${version}.${extension}`), "utf8")
          .catch((error: NodeJS.ErrnoException) => {
            if (error.code !== "ENOENT") throw error;
            return null;
          });
      results.push({
        name,
        code: result.code,
        stdout: result.stdout,
        diagnostic: (result.stderr.split(/\n {4}at /)[0] ?? "").replace(/^Error: /, "").trimEnd(),
        markdown: await artifact("raw", "md"),
        manifest: await artifact("manifest", "json"),
        context: await artifact("context", "json"),
        actions: (await readFile(output, "utf8")).replace(/ghadelimiter_[\da-f-]+/g, "<delimiter>")
          .replaceAll("\r\n", "\n"),
      });
    }
    return Response.json(results);
  });
}
