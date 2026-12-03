import { beforeAll, expect } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const cases = await selectedPinnedTests(
  "packages/release-tooling/test/release-render.test.ts",
  "e473ba52bd4d0aa39604c6c5fee45108ca3eca036734b7b8b44cf6baf87b7293",
  "AI release-note rewrites",
  [
    "neutralizes unsupported Markdown in deterministic copy",
    "renders validated copy without exposing release structure",
    "uses deterministic copy for a missing rewrite",
    "rejects an unknown rewrite",
    "rejects duplicate rewrite IDs",
    "rejects unsupported fields at the schema boundary",
    "renders migration copy for a non-breaking change that asks users to act",
    "uses deterministic copy when a migration quotes code missing from the changeset",
    "uses deterministic copy when a migration hides code in doubled backticks",
    "uses deterministic copy when an escaped backtick shifts a code span",
    "uses deterministic copy when a breaking rewrite has no migration",
    "renders migration copy for a breaking change",
    "lists an action shared by several packages once",
    "credits commit authors alongside the pull request author",
    "allows safe identifiers inside inline code",
  ],
);

function renderInput(
  rewrites: unknown,
  breaking = false,
  changesetDescription = "Avoid duplicate session requests.",
) {
  return {
    rewrites,
    manifest: {
      repository: "better-auth/better-auth",
      version: "1.6.28",
      commitRef: "86faaee",
      previousTag: "v1.6.27",
      packageMetadata: {
        "better-auth": {
          newPackage: false,
          referenceLabel: "CHANGELOG",
          referenceUrl:
            "https://github.com/better-auth/better-auth/blob/86faaee/packages/better-auth/CHANGELOG.md",
        },
      },
      entries: [
        {
          id: "pr-10769:better-auth",
          rewriteKey: "pr-10769",
          title: "fix(client): avoid duplicate requests",
          changesetDescription,
          prNumber: 10769,
          author: "bytaesu",
          commitAuthors: [],
          domain: "core",
          packageName: "better-auth",
          changeType: breaking ? "breaking" : "fix",
          breaking,
        },
      ],
    },
  };
}

type RenderInput = { manifest: unknown; rewrites: unknown };
type Receipt = { code: number; body: string | null; diagnostic: string };
type Rewrite = { title: string; migration: string | null };

function renderBindings(run: (input: RenderInput) => Receipt) {
  return {
    expect,
    renderReleaseRewrites(...arguments_: Parameters<typeof renderInput>) {
      const observed = run(renderInput(...arguments_));
      return { status: observed.code, output: observed.body, stderr: observed.diagnostic };
    },
    formatReleaseBody(manifest: unknown, rewrites: Record<string, Rewrite> = {}) {
      // The pinned formatter takes a rewrite map. The CLI accepts the same
      // entries as an array in its rewrites file.
      const observed = run({
        manifest,
        rewrites: {
          rewrites: Object.entries(rewrites).map(([id, rewrite]) => ({ id, ...rewrite })),
        },
      });
      if (observed.code !== 0 || observed.body === null) {
        throw new Error(`The release formatter failed: ${observed.diagnostic}`);
      }
      return observed.body;
    },
  };
}

const probes = new Map<string, RenderInput>();

beforeAll(async () => {
  const captured = new Error("Captured the pinned render input");
  for (const test of cases) {
    await expect(
      test.run(
        renderBindings((input) => {
          probes.set(JSON.stringify(input), input);
          throw captured;
        }),
        { record: false },
      ),
    ).rejects.toBe(captured);
  }
});

compatScenario(
  "pinned release rewrite assertions run against both render commands",
  async (ctx) => {
    const result = await ctx.rawRequest({
      method: "POST",
      path: "/api/auth/__test/release-render",
      json: [...probes.values()],
    });
    expect(result.status).toBe(200);
    expect(result.body).toBeInstanceOf(Array);
    expect(result.body).toHaveLength(probes.size);
    const rendered = result.body as Receipt[];
    const byInput = new Map([...probes.keys()].map((key, index) => [key, rendered[index]!]));
    await replayPinnedTests(
      cases,
      renderBindings((input) => {
        const observed = byInput.get(JSON.stringify(input));
        if (!observed) throw new Error("Missing release render observation");
        return observed;
      }),
    );
    return rendered;
  },
  [],
  120_000,
);
