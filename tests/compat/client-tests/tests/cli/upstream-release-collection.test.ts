import { isDeepStrictEqual } from "node:util";

import { expect } from "vitest";
import { z } from "zod";

import pinnedCases from "../../../fixtures/pinned-release-collection.json" with { type: "json" };
import { replayPinnedTests, selectedPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/release-tooling/test/release-collection.test.ts",
  "9adff0a876aa6cdd6bed582eb9dfca62888a9ab98282a9ddcfa5b8ff04449c26",
  "release changeset collection",
  [
    "finds consumed changesets before release follow-up commits",
    "keeps the PR title for every changeset a PR adds",
    "shortens orphan titles taken from a long first line",
    "ignores later changeset deletions that did not create the version",
    "finds changesets consumed inside a merged version PR",
    "finds changesets deleted before the version transition",
    "uses an explicit commit ref even when a stale version tag exists",
    "matches standalone changesets to PR subjects without their suffix",
    "uses consumed changesets as the release entry source",
    "preserves mixed-case changeset identifiers",
    "keeps an untagged version eligible across later retry commits",
  ],
);

const command = z.object({ status: z.number(), stderr: z.string(), stdout: z.string() });
const candidate = command.extend({ actionsOutput: z.string() });
const receipt = z.object({
  collection: z.record(
    z.string(),
    z.object({ commitRef: z.string().regex(/^[0-9a-f]{40}$/), command }),
  ),
  candidate: z.object({ before: candidate, after: candidate }),
});

compatScenario(
  "pinned release collection assertions run against both CLI commands",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/release-collection/pinned-history",
    });
    expect(response.status).toBe(200);
    const observed = receipt.parse(response.body);
    expect(Object.keys(observed.collection).sort()).toEqual(Object.keys(pinnedCases).sort());

    const unused = new Set([...Object.keys(pinnedCases), "before", "after"]);
    let workspace: string | undefined;
    let tagged = false;
    function fixture(name: string | undefined) {
      if (name === undefined || name !== workspace || !observed.collection[name]) {
        throw new Error("Pinned callback used a different release fixture");
      }
      return observed.collection[name];
    }
    function take(name: string) {
      if (!unused.delete(name)) throw new Error(`Pinned callback reused the ${name} observation`);
    }

    // The servers own the Git workspaces. The callback's workspace argument
    // identifies which command results came from its original fixture options.
    await replayPinnedTests(cases, {
      expect,
      createReleaseWithFollowUpCommit(options = {}) {
        if (workspace)
          throw new Error("The previous pinned callback did not release its workspace");
        workspace = Object.entries(pinnedCases).find(([, pinned]) =>
          isDeepStrictEqual(pinned, options),
        )?.[0];
        return { workspace, commitRef: fixture(workspace).commitRef };
      },
      collectReleaseNotes(
        version: string,
        options: { workspace: string; branch: string; commitRef: string },
      ) {
        const observed = fixture(options.workspace);
        if (
          version !== "2.0.0" ||
          options.branch !== "HEAD" ||
          options.commitRef !== observed.commitRef
        ) {
          throw new Error("Pinned callback used different CLI collection arguments");
        }
        take(options.workspace);
        return observed.command;
      },
      detectReleaseCandidate(version: string, branch: string, name: string) {
        if (version !== "2.0.0" || name !== "follow-up" || fixture(name).commitRef !== branch) {
          throw new Error("Pinned callback used different CLI candidate arguments");
        }
        const phase = tagged ? "after" : "before";
        take(phase);
        return observed.candidate[phase];
      },
      git(name: string, args: string[]) {
        if (
          unused.has("before") ||
          tagged ||
          !isDeepStrictEqual(args, ["tag", "v2.0.0", fixture(name).commitRef])
        ) {
          throw new Error("Pinned callback changed the release tag outside the observed sequence");
        }
        tagged = true;
      },
      rmSync(name: string, options: { recursive: boolean }) {
        fixture(name);
        if (!options.recursive) throw new Error("Expected recursive release fixture cleanup");
        workspace = undefined;
      },
    });
    expect(workspace).toBeUndefined();
    expect(unused.size).toBe(0);
    return observed;
  },
  [],
  120_000,
);
