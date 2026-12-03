import { execFile, execFileSync } from "node:child_process";
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { observePinnedReleaseChecks } from "../../fixtures/pinned-release-collection-checks.mjs";
import pinnedCases from "../../fixtures/pinned-release-collection.json" with { type: "json" };
import { collectCliExit } from "./cli-runner";
import { withReleaseSource } from "./release-render-fixture";

const execute = promisify(execFile);

export async function pinnedReleaseChecksFixture() {
  return withReleaseSource(async (checkout) =>
    Response.json(
      await observePinnedReleaseChecks(process.execPath, [
        join(checkout, "packages/release-tooling/src/commands/release-notes.ts"),
      ]),
    ),
  );
}

async function runReleaseNotes(
  program: string,
  workspace: string,
  args: string[],
  { actions, sha }: { actions?: string; sha?: string },
) {
  if (actions) await writeFile(actions, "");
  const { code, stdout, stderr } = await collectCliExit(
    execute(process.execPath, [program, ...args], {
      cwd: workspace,
      env: {
        PATH: process.env.PATH,
        NO_COLOR: "1",
        GITHUB_REPOSITORY: "better-auth/better-auth",
        GITHUB_WORKSPACE: workspace,
        GITHUB_OUTPUT: actions,
        GITHUB_SHA: sha,
      },
      timeout: 10_000,
    }),
  );
  return {
    status: code,
    stdout,
    stderr: (stderr.split(/\n {4}at /)[0] ?? "").replace(/^Error: /, "").trimEnd(),
    ...(actions && {
      actionsOutput: (await readFile(actions, "utf8"))
        .replace(/ghadelimiter_[\da-f-]+/g, "<delimiter>")
        .replaceAll("\r\n", "\n"),
    }),
  };
}

export async function releaseCollectionFixture() {
  return withReleaseSource(async (checkout) => {
    const workspace = join(checkout, "release-collection");
    await mkdir(workspace);
    execFileSync("git", [
      "init",
      "--quiet",
      "--object-format=sha1",
      "--initial-branch=main",
      workspace,
    ]);
    execFileSync("git", ["fast-import", "--quiet"], {
      cwd: workspace,
      input: await readFile(
        new URL("../../fixtures/release-collection.fast-import", import.meta.url),
      ),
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
      const args = ["collect", "--version", version];
      if (branch) args.push("--branch", branch);
      if (commitRef) args.push("--commit-ref", commitRef);
      if (dryRun) args.push("--dry-run");
      const result = await runReleaseNotes(program, workspace, args, { actions: output, sha });
      const artifact = (kind: string, extension: string) =>
        readFile(join(workspace, `.release-notes-${kind}-${version}.${extension}`), "utf8").catch(
          (error: NodeJS.ErrnoException) => {
            if (error.code !== "ENOENT") throw error;
            return null;
          },
        );
      results.push({
        name,
        code: result.status,
        stdout: result.stdout,
        diagnostic: result.stderr,
        markdown: await artifact("raw", "md"),
        manifest: await artifact("manifest", "json"),
        context: await artifact("context", "json"),
        actions: result.actionsOutput,
      });
    }
    return Response.json(results);
  });
}

export async function pinnedReleaseCollectionFixture() {
  return withReleaseSource(async (checkout) => {
    const history = join(checkout, "pinned-history");
    const git = (cwd: string, ...args: string[]) =>
      execFileSync("git", args, {
        cwd,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    git(checkout, "init", "--quiet", "--bare", "--object-format=sha1", history);
    execFileSync("git", ["fast-import", "--quiet"], {
      cwd: history,
      input: await readFile(
        new URL("../../fixtures/pinned-release-collection.fast-import", import.meta.url),
      ),
    });

    const program = join(checkout, "packages/release-tooling/src/commands/release-notes.ts");
    const collection = Object.fromEntries(
      await Promise.all(
        Object.entries(pinnedCases).map(async ([name, options]) => {
          const workspace = join(checkout, name);
          git(
            checkout,
            "clone",
            "--quiet",
            "--shared",
            "--single-branch",
            "--no-tags",
            "--branch",
            name,
            history,
            workspace,
          );
          const firstCommit = git(workspace, "rev-list", "--max-parents=0", "HEAD");
          git(workspace, "tag", "v1.0.0", firstCommit);
          if ("staleReleaseTag" in options && options.staleReleaseTag) {
            git(workspace, "tag", "v2.0.0", firstCommit);
          }
          const commitRef = git(workspace, "rev-parse", "HEAD");
          const command = await runReleaseNotes(
            program,
            workspace,
            [
              "collect",
              "--version",
              "2.0.0",
              "--branch",
              "HEAD",
              "--commit-ref",
              commitRef,
              "--dry-run",
            ],
            { sha: commitRef },
          );
          return [name, { commitRef, command }] as const;
        }),
      ),
    );

    const workspace = join(checkout, "follow-up");
    const { commitRef } = collection["follow-up"]!;
    const args = ["candidate", "--version", "2.0.0", "--branch", commitRef];
    const actions = join(checkout, "candidate-output");
    const before = await runReleaseNotes(program, workspace, args, { actions });
    git(workspace, "tag", "v2.0.0", commitRef);
    const after = await runReleaseNotes(program, workspace, args, { actions });
    return Response.json({ collection, candidate: { before, after } });
  });
}
