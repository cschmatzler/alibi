import { execFile, execFileSync } from "node:child_process";
import { readFile, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";

const execute = promisify(execFile);

function runReleaseProgram(program: string, cwd: string, args: string[]) {
  return collectCliExit(
    execute(process.execPath, [program, ...args], {
      cwd,
      env: { PATH: process.env.PATH, NO_COLOR: "1" },
      timeout: 10_000,
    }),
  );
}

async function observeArtifact(
  result: Awaited<ReturnType<typeof runReleaseProgram>>,
  output: string,
  manifest?: string,
) {
  const body = await readFile(output, "utf8").catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
    return null;
  });
  const diagnostic =
    result.code === 0
      ? result.stderr.trimEnd()
      : (result.stderr.split(/\n {4}at /)[0] ?? "").replace(/^Error: /, "").trimEnd();
  return {
    code: result.code,
    body,
    stdout: result.stdout.replace(output, "<output>"),
    diagnostic: manifest ? diagnostic.replace(manifest, "<manifest>") : diagnostic,
  };
}

const renderScript = `
import { applyReleaseRewrites } from "./packages/release-tooling/src/release-notes/render.ts";
import { runCommand } from "./packages/release-tooling/src/command.ts";
const [manifest, rewrites, output] = process.argv.slice(2);
await runCommand(() => applyReleaseRewrites(manifest, rewrites, output));
`;

export async function releaseRenderFixture(request: Request) {
  const cases = (await request.json()) as {
    manifest: unknown;
    rewrites: unknown;
    manifestSource?: string;
    rewritesSource?: string;
  }[];
  return withReleaseSource(async (checkout) => {
    const program = join(checkout, "compat-release-render.mjs");
    await writeFile(program, renderScript);
    const results = [];
    for (const [index, input] of cases.entries()) {
      const manifest = join(checkout, `manifest-${index}.json`);
      const rewrites = join(checkout, `rewrites-${index}.json`);
      const output = join(checkout, `release-${index}.md`);
      await Promise.all([
        writeFile(manifest, input.manifestSource ?? JSON.stringify(input.manifest)),
        writeFile(rewrites, input.rewritesSource ?? JSON.stringify(input.rewrites)),
      ]);
      const result = await runReleaseProgram(program, checkout, [manifest, rewrites, output]);
      results.push(await observeArtifact(result, output, manifest));
    }
    return Response.json(results);
  });
}

type ReleaseCommentInput = {
  version: string;
  head: string;
  text: string;
} & (
  | {
      mode: "wrap";
      source?: "raw" | "ai";
      fallbacks?: unknown[];
      fallbacksSource?: string;
      merged?: boolean;
    }
  | { mode: "extract" }
);

export async function releaseCommentFixture(request: Request) {
  const cases = (await request.json()) as ReleaseCommentInput[];
  return withReleaseSource(async (checkout) => {
    const program = join(
      checkout,
      "packages/release-tooling/src/commands/release-notes-comment.ts",
    );
    const results = [];
    for (const [index, input] of cases.entries()) {
      const path = join(checkout, `comment-${index}.md`);
      const output = join(checkout, `notes-${index}.md`);
      await writeFile(path, input.text);
      const args = [
        input.mode,
        "--version",
        input.version,
        "--head",
        input.head,
        "--output",
        output,
      ];
      if (input.mode === "wrap") {
        args.push("--body", path);
        if (input.source) args.push("--source", input.source);
        if (input.fallbacksSource !== undefined) args.push("--fallbacks", input.fallbacksSource);
        else if (input.fallbacks !== undefined)
          args.push("--fallbacks", JSON.stringify(input.fallbacks));
        if (input.merged) args.push("--merged");
      } else {
        args.push("--comment", path);
      }
      results.push(await observeArtifact(await runReleaseProgram(program, checkout, args), output));
    }
    return Response.json(results);
  });
}

const historyScript = `
import { setOutput } from "./packages/release-tooling/src/actions-output.ts";
import { runCommand } from "./packages/release-tooling/src/command.ts";
import { findPendingChangesets, findUnreleasedVersionCommit } from "./packages/release-tooling/src/release-notes/collect.ts";
import { parseSchema, releaseVersionSchema } from "./packages/release-tooling/src/release-notes/schema.ts";
const [actionFile, operation, value, ref] = process.argv.slice(2);
process.env.GITHUB_OUTPUT = actionFile;
await runCommand(() => {
  if (operation === "check-changesets") {
    const pending = findPendingChangesets(value);
    if (pending.length) throw new Error("Release contains unconsumed changesets:\\n" + pending.join("\\n"));
    return;
  }
  const version = parseSchema(releaseVersionSchema, value, "Invalid version");
  if (operation === "validate") return;
  const commit = findUnreleasedVersionCommit(version, ref);
  setOutput("release", String(commit !== null));
  setOutput("version", version);
  if (commit) setOutput("version_commit", commit);
});
`;

export async function releaseHistoryFixture() {
  return withReleaseSource(async (checkout) => {
    const gitFixture = fileURLToPath(
      new URL("../../fixtures/release-history.fast-import", import.meta.url),
    );
    const workspace = join(checkout, "history");
    execFileSync("git", [
      "init",
      "--quiet",
      "--object-format=sha1",
      "--initial-branch=main",
      workspace,
    ]);
    execFileSync("git", ["fast-import", "--quiet"], {
      cwd: workspace,
      input: await readFile(gitFixture),
    });
    const program = join(checkout, "compat-release-history.mjs");
    const actions = join(workspace, "actions-output");
    await writeFile(program, historyScript);
    const cases = {
      validVersion: ["validate", "1.8.0-beta.3"],
      invalidVersion: ["validate", "1.8.0+build"],
      consumed: ["check-changesets", "main"],
      pending: ["check-changesets", "release"],
      stateNull: ["check-changesets", "state-null"],
      stateEmpty: ["check-changesets", "state-empty"],
      stateString: ["check-changesets", "state-string"],
      stateMixed: ["check-changesets", "state-mixed"],
      stateSyntax: ["check-changesets", "state-syntax"],
      packageSyntax: ["candidate", "1.7.30", "package-syntax"],
      candidate: ["candidate", "1.7.29", "release"],
      published: ["candidate", "1.7.28", "release"],
      beta: ["candidate", "1.8.0-beta.3", "beta"],
      missing: ["candidate", "1.7.30", "release"],
      missingTag: ["candidate", "1.0.0", "release"],
    };
    const results = Object.fromEntries(
      await Promise.all(
        Object.entries(cases).map(async ([name, args]) => {
          const actionFile = `${actions}-${name}`;
          await writeFile(actionFile, "");
          const { code, stdout, stderr } = await runReleaseProgram(program, workspace, [
            actionFile,
            ...args,
          ]);
          return [
            name,
            {
              code,
              stdout,
              diagnostic: (stderr.split(/\n {4}at /)[0] ?? "").replace(/^Error: /, "").trimEnd(),
              actions: (await readFile(actionFile, "utf8"))
                .replace(/ghadelimiter_[\da-f-]+/g, "<delimiter>")
                .replaceAll("\r\n", "\n"),
            },
          ];
        }),
      ),
    );
    return Response.json(results);
  });
}

export async function withReleaseSource(run: (checkout: string) => Promise<Response>) {
  const { upstreamSource } = await import("../../client-tests/support/assurance/source");
  const checkout = await upstreamSource();
  try {
    await symlink(
      fileURLToPath(new URL("../node_modules", import.meta.url)),
      join(checkout, "node_modules"),
      "junction",
    );
    return await run(checkout);
  } finally {
    await rm(checkout, { recursive: true, force: true });
  }
}
