import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { beforeAll, expect } from "vitest";

import { withReleaseSource } from "../../../reference-server/fixtures/release-render-fixture";
import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { pinnedPureTests } from "../../support/assurance/upstream-tests";
import { compatScenario } from "../../support/scenario";

const suite = await pinnedPureTests(
  "packages/release-tooling/test/release-notes-comment.test.ts",
  "54261feedc4037506ab8f776421da0909affe793ee0fa56a5b7bb89fb44e9890",
  {
    "../src/release-notes/comment.ts": ["extractReleaseNotesComment", "wrapReleaseNotesComment"],
  },
);

type WrapOptions = {
  source?: "raw" | "ai";
  fallbacks?: unknown[];
  merged?: boolean;
};

type Input = { version: string; head: string; text: string } & (
  | ({ mode: "wrap" } & WrapOptions)
  | { mode: "extract" }
);
type Receipt = { code: number; body: string | null; diagnostic: string; stdout: string };

function releaseCommentBindings(run: (input: Input) => Receipt) {
  function body(input: Input) {
    const receipt = run(input);
    if (receipt.code !== 0) throw new Error(receipt.diagnostic);
    return receipt.body!;
  }
  return {
    expect,
    wrapReleaseNotesComment(version: string, head: string, text: string, options?: WrapOptions) {
      return body({ mode: "wrap", version, head, text, ...options });
    },
    extractReleaseNotesComment(text: string, version: string, head: string) {
      return body({ mode: "extract", version, head, text });
    },
  };
}

const probes = new Map<string, { input: Input; expected: Receipt }>();

beforeAll(async () => {
  await withReleaseSource(async (checkout) => {
    const module = pathToFileURL(
      join(checkout, "packages/release-tooling/src/release-notes/comment.ts"),
    );
    const published = (await import(/* @vite-ignore */ module.href)) as Omit<
      ReturnType<typeof releaseCommentBindings>,
      "expect"
    >;
    suite.run(
      releaseCommentBindings((input) => {
        let expected: Receipt;
        try {
          const { version, head, text } = input;
          const body =
            input.mode === "wrap"
              ? published.wrapReleaseNotesComment(version, head, text, input)
              : published.extractReleaseNotesComment(text, version, head);
          expected = { code: 0, body, stdout: "", diagnostic: "" };
        } catch (error) {
          expected = { code: 1, body: null, stdout: "", diagnostic: (error as Error).message };
        }
        probes.set(JSON.stringify(input), { input, expected });
        return expected;
      }),
      { record: false },
    );
  });
});

compatScenario(
  "pinned release comment assertions run against both tooling commands",
  async (ctx) => {
    const cases = [...probes.values()];
    const observed = (await assertExactJsonModel(
      cases.map(({ expected }) => expected),
      async () => {
        const result = await ctx.actor().fetch("/api/auth/__test/release-comment", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cases.map(({ input }) => input)),
        });
        expect(result.status).toBe(200);
        return result;
      },
    )) as Receipt[];
    const byInput = new Map([...probes.keys()].map((key, index) => [key, observed[index]!]));
    suite.run(
      releaseCommentBindings((input) => {
        const receipt = byInput.get(JSON.stringify(input));
        if (!receipt) throw new Error("Missing release comment observation");
        return receipt;
      }),
    );
  },
  [],
  120_000,
);
