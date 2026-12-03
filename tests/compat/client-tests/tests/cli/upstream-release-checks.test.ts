import { isDeepStrictEqual } from "node:util";

import { expect } from "vitest";
import { z } from "zod";

import { replayPinnedTests, selectedPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const source = "packages/release-tooling/test/release-collection.test.ts";
const sha = "9adff0a876aa6cdd6bed582eb9dfca62888a9ab98282a9ddcfa5b8ff04449c26";
const cases = (
  await Promise.all([
    selectedPinnedTests(source, sha, "release version validation", [
      "uses strict semver validation",
    ]),
    selectedPinnedTests(source, sha, "release manifest validation", [
      "rejects releases without visible entries",
    ]),
    selectedPinnedTests(source, sha, "release changeset readiness", [
      "rejects pending stable changesets",
      "accepts changesets already consumed by a prerelease",
      "rejects new changesets added after a prerelease",
    ]),
    selectedPinnedTests(source, sha, "release changeset collection", [
      "selects the previous stable and prerelease tags",
      "uses only changesets consumed by the release commit",
      "preserves every package declared by a consumed changeset",
      "credits the authors of the squash commit for every changeset of a PR",
    ]),
  ])
).flat();

const command = z.object({ status: z.number(), stderr: z.string(), stdout: z.string() });
const gitCommit = z.string().regex(/^[0-9a-f]{40}$/);
const receipt = z.object({
  versions: z.record(z.string(), command),
  manifest: z.object({ input: z.json(), command }),
  readiness: z.array(z.object({ input: z.array(z.array(z.string())), command })),
  releases: z.record(z.string(), command),
  authors: z.object({
    input: z.json(),
    commitRef: gitCommit,
    squashCommit: gitCommit,
    requested: z.array(gitCommit),
    authors: z.array(z.string()),
    entries: z.array(z.object({ rewriteKey: z.string(), commitAuthors: z.array(z.string()) })),
  }),
});

compatScenario(
  "pinned release validation and tagged history assertions run against both CLI commands",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/release-collection/pinned-checks",
    });
    expect(response.status).toBe(200);
    const observed = receipt.parse(response.body);
    const releaseManifestSchema = Symbol("releaseManifestSchema");
    // Each server owns its workspaces and captures command output before replay.
    // The callbacks use opaque fixture names to select those observations.
    const authorsWorkspace = "authors";
    const originalCwd = "repository";
    let cwd = originalCwd;

    await replayPinnedTests(cases, {
      expect,
      validateReleaseVersion(version: string) {
        const result = observed.versions[version];
        if (!result) throw new Error("Missing version validation observation");
        return result;
      },
      releaseManifestSchema,
      parseSchema(schema: symbol, input: unknown, label: string) {
        if (
          schema !== releaseManifestSchema ||
          label !== "Invalid release manifest" ||
          !isDeepStrictEqual(input, observed.manifest.input)
        ) {
          throw new Error("Missing exact manifest input observation");
        }
        const result = observed.manifest.command;
        if (result.status !== 0) throw new Error(result.stderr);
        return input;
      },
      createChangesetStateFixture(changesets: string[], consumed?: string[]) {
        const input = consumed === undefined ? [changesets] : [changesets, consumed];
        const index = observed.readiness.findIndex((entry) =>
          isDeepStrictEqual(input, entry.input),
        );
        if (index < 0) throw new Error("Missing exact changeset-state observation");
        return index;
      },
      checkReleaseChangesets(index: number) {
        const result = observed.readiness[index];
        if (!result) throw new Error("Missing readiness observation");
        return result.command;
      },
      findPreviousTag(version: string, prerelease: boolean, ref: string) {
        const result = observed.releases[version];
        if (!result || prerelease !== version.includes("-") || ref !== `v${version}`) {
          throw new Error("Missing exact release-tag observation");
        }
        if (result.status !== 0) throw new Error(result.stderr);
        const previousTag = result.stdout.match(/^  Previous tag: (v\S+)$/m)?.[1];
        if (!previousTag) throw new Error("The release CLI did not report a previous tag");
        return previousTag;
      },
      collectReleaseNotes(version: string) {
        const result = observed.releases[version];
        if (!result) throw new Error("Missing tagged release observation");
        return result;
      },
      createReleaseWithFollowUpCommit(options: unknown) {
        if (!isDeepStrictEqual(options, observed.authors.input)) {
          throw new Error("Missing exact contributor history observation");
        }
        return { workspace: authorsWorkspace, commitRef: observed.authors.commitRef };
      },
      process: {
        cwd: () => cwd,
        chdir(directory: string) {
          if (directory !== authorsWorkspace && directory !== originalCwd) {
            throw new Error("Unknown pinned release workspace");
          }
          cwd = directory;
        },
      },
      async collectEntries(
        github: { getCommitAuthors(sha: string): Promise<string[]> },
        version: string,
        branch: string,
        commitRef: string,
      ) {
        if (
          cwd !== authorsWorkspace ||
          version !== "2.0.0" ||
          branch !== "HEAD" ||
          commitRef !== observed.authors.commitRef
        ) {
          throw new Error("Missing exact contributor collection observation");
        }
        // Replay the real GraphQL object IDs through the original GitHubReader
        // stub so the callback can assert which commits the collector requested.
        for (const sha of observed.authors.requested) {
          if (!isDeepStrictEqual(await github.getCommitAuthors(sha), observed.authors.authors)) {
            throw new Error("The original stub returned different fixture authors");
          }
        }
        return observed.authors.entries;
      },
      git(workspace: string, args: string[]) {
        if (
          workspace !== authorsWorkspace ||
          !isDeepStrictEqual(args, ["log", "--format=%H", "--fixed-strings", "--grep=(#42)"])
        ) {
          throw new Error("Missing independent squash-commit observation");
        }
        return observed.authors.squashCommit;
      },
      rmSync() {
        // The server removed the isolated workspace after recording its results.
      },
    });
    return observed;
  },
  [],
  120_000,
);
