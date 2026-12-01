import { expect } from "vitest";
import { z } from "zod";

import { compatScenario } from "../../support/scenario";

const observation = z.object({
  name: z.string(),
  code: z.number(),
  stdout: z.string(),
  diagnostic: z.string(),
  markdown: z.string().nullable(),
  manifest: z.string().nullable(),
  context: z.string().nullable(),
  actions: z.string(),
});

compatScenario(
  "release collection reconstructs consumed changesets and handles beta and cherry-picked history",
  async (ctx) => {
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-collection`);
    expect(response.status).toBe(200);
    const [stable, beta, cherry, empty] = z
      .array(observation)
      .length(4)
      .parse(await response.json());

    expect(stable).toMatchObject({ name: "stable", code: 0, diagnostic: "" });
    const manifest = JSON.parse(stable!.manifest!);
    expect(manifest).toMatchObject({
      repository: "better-auth/better-auth",
      version: "1.7.29",
      commitRef: "stable",
      previousTag: "v1.7.28",
      packageMetadata: {
        "better-auth": { newPackage: false, referenceLabel: "CHANGELOG" },
        auth: { newPackage: false, referenceLabel: "README" },
        "@better-auth/new": { newPackage: true, referenceLabel: "README" },
      },
    });
    expect(
      manifest.entries.map((entry: { id: string; changeType: string }) => [
        entry.id,
        entry.changeType,
      ]),
    ).toEqual([
      ["pr-21:auth", "feat"],
      ["pr-21:pr-21:better-auth", "breaking"],
      ["pr-21:pr-21:@better-auth/new", "breaking"],
      ["orphan:@better-auth/new", "fix"],
    ]);
    expect(JSON.parse(stable!.context!)["pr-21:pr-21"].packageNames).toEqual([
      "better-auth",
      "@better-auth/new",
    ]);
    expect(stable!.markdown!.match(/Regenerate `Config` after upgrading\./g)).toHaveLength(1);
    expect(stable!.actions).toContain("previous_tag<<<delimiter>\nv1.7.28\n<delimiter>");

    expect(beta).toMatchObject({
      name: "beta",
      code: 0,
      markdown: null,
      manifest: null,
      context: null,
      actions: "",
      diagnostic: "",
    });
    expect(beta!.stdout).toContain("Previous tag: v1.8.0-beta.1");
    expect(beta!.stdout).toContain("Found 1 entries");
    expect(beta!.stdout).toContain('"beta-only"');
    expect(beta!.stdout).toContain("Describe the new beta flags.");
    expect(beta!.stdout).not.toContain("Name the new package in the help text.");

    expect(cherry).toMatchObject({ name: "cherry", code: 0, diagnostic: "" });
    expect(cherry!.stdout).toContain("Filtered 1 already-released PRs");
    expect(JSON.parse(cherry!.manifest!).entries.map((entry: { id: string }) => entry.id)).toEqual([
      "pr-45:auth",
    ]);

    expect(empty).toMatchObject({
      name: "empty",
      code: 1,
      markdown: null,
      manifest: null,
      context: null,
      actions: "",
      diagnostic:
        "Release manifest must contain at least one valid entry\n✖ Too small: expected array to have >=1 items\n  → at entries",
    });
    return [stable, beta, cherry, empty];
  },
  [],
  120_000,
);
