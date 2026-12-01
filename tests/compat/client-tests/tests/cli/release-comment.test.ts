import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

const version = "1.7.29";
const head = "a2ffc55edb7e987e6e09ec83f9c080f8319c177c";
const protocol = "<!-- better-auth-release-notes:v1 -->";
const bodyStart = "<!-- release-body:start -->";
const bodyEnd = "<!-- release-body:end -->";
const notes = [
  "## `better-auth`",
  "",
  "- Corrected the café locale 🧪.",
  `- Kept the literal \`${bodyEnd}\` inside inline code.`,
  "",
  "\`\`\`md",
  bodyStart,
  "\`\`\`",
].join("\n");

function comment(preface: string, instructions: string) {
  return [
    protocol,
    `<!-- release-version:${version} -->`,
    `<!-- release-head:${head} -->`,
    "",
    `${preface}# Release preview: v${version}`,
    "",
    "---",
    "",
    bodyStart,
    "",
    notes,
    "",
    bodyEnd,
    "",
    "---",
    "",
    instructions,
  ].join("\n");
}

const draft = [
  "> [!TIP]",
  "> **For maintainers:** You can edit the notes above, but keep the hidden markers intact. If the head changes, this PR returns to Draft. Rerun `/release-notes` after any update. Merging this PR approves the preview.",
].join("\n");
const merged = [
  "> [!IMPORTANT]",
  "> **For maintainers:** This PR is already merged. Review and edit the notes above without changing the hidden markers. Re-run the original failed Release workflow when they are ready.",
].join("\n");
const raw = [
  "> [!NOTE]",
  "> **I'm touching grass.**",
  ">",
  "> Rerun `/release-notes` anytime. If I'm back, I'll take it from there. Otherwise, the raw notes below are yours to review and edit.",
  "",
  "",
].join("\n");
const fallbackWarning = [
  "> [!WARNING]",
  "> **2 release notes need a closer look.**",
  ">",
  "> I couldn't confidently improve the copy below, so I kept the original wording.",
  ">",
  "> - #21: Confirm defaults<br><sub>`Mention @team`</sub>",
  "> - `Review <Config>`<br><sub>Keep `mode` visible.</sub>",
  ">",
  "> Review or edit the original wording before merging.",
  "",
  "",
].join("\n");

function success(body: string) {
  return { code: 0, body, stdout: "", diagnostic: "" };
}

function failure(diagnostic: string) {
  return { code: 1, body: null, stdout: "", diagnostic };
}

compatScenario(
  "release comments preserve approved Markdown and reject stale or ambiguous markers",
  async (ctx) => {
    const identity = { version, head };
    const aiComment = comment(fallbackWarning, merged);
    const rawComment = comment(raw, draft);
    const cases = [
      {
        input: {
          ...identity,
          mode: "wrap",
          text: `\r\n${notes}\n`,
          merged: true,
          fallbacks: [
            { title: "Confirm defaults", prNumber: 21, reason: " Mention @team " },
            { title: "Review <Config>", prNumber: null, reason: "Keep `mode` visible." },
          ],
        },
        expected: success(aiComment),
      },
      {
        input: { ...identity, mode: "wrap", text: notes, source: "raw" },
        expected: success(rawComment),
      },
      {
        input: { ...identity, mode: "wrap", text: notes, fallbacks: { title: "Unexpected" } },
        expected: failure(
          "Invalid release-note fallbacks\n✖ Invalid input: expected array, received object",
        ),
      },
      {
        input: { ...identity, mode: "wrap", text: notes, fallbacks: null },
        expected: failure(
          "Invalid release-note fallbacks\n✖ Invalid input: expected array, received null",
        ),
      },
      {
        input: {
          ...identity,
          mode: "wrap",
          text: notes,
          fallbacks: [
            null,
            { title: "", prNumber: 1.5, reason: " \uFEFF\t ", extra: true },
            { title: "😀".repeat(501), reason: "😀".repeat(501) },
          ],
        },
        expected: failure(
          [
            "Invalid release-note fallbacks",
            "✖ Invalid input: expected object, received null",
            "  → at [0]",
            '✖ Unrecognized key: "extra"',
            "  → at [1]",
            "✖ Too small: expected string to have >=1 characters",
            "  → at [1].title",
            "✖ Invalid input: expected int, received number",
            "  → at [1].prNumber",
            "✖ Too small: expected string to have >=1 characters",
            "  → at [1].reason",
            "✖ Too big: expected string to have <=500 characters",
            "  → at [2].title",
            "✖ Invalid input: expected number, received undefined",
            "  → at [2].prNumber",
            "✖ Too big: expected string to have <=500 characters",
            "  → at [2].reason",
          ].join("\n"),
        ),
      },
      {
        input: {
          ...identity,
          mode: "wrap",
          text: notes,
          source: "raw",
          fallbacks: [{ title: "😀".repeat(500), prNumber: null, reason: ` ${"😀".repeat(500)} ` }],
        },
        expected: success(rawComment),
      },
      {
        input: { ...identity, mode: "extract", text: aiComment },
        expected: success(notes),
      },
      {
        input: { ...identity, mode: "extract", text: rawComment.replace("café", "edited café") },
        expected: success(notes.replace("café", "edited café")),
      },
      {
        input: { ...identity, mode: "wrap", text: `\n${bodyEnd}\n` },
        expected: failure("Release notes cannot contain reserved workflow markers"),
      },
      {
        input: { ...identity, mode: "wrap", text: " \uFEFF\t " },
        expected: failure("Release notes cannot be empty"),
      },
      {
        input: { ...identity, mode: "wrap", text: notes, version: "1.7.29+build" },
        expected: failure("Invalid release version\n✖ must be a strict semantic version"),
      },
      {
        input: { ...identity, mode: "wrap", text: notes, head: "main" },
        expected: failure("Invalid release head SHA: main"),
      },
      {
        input: { ...identity, mode: "extract", text: aiComment.replace(head, "0".repeat(40)) },
        expected: failure(`Expected exactly one <!-- release-head:${head} --> marker`),
      },
      {
        input: { ...identity, mode: "extract", text: `${protocol}\n\n${aiComment}` },
        expected: failure(`Expected exactly one ${protocol} marker`),
      },
      {
        input: {
          ...identity,
          mode: "extract",
          text: aiComment.replace(
            `\n${bodyStart}\n\n${notes}\n\n${bodyEnd}\n`,
            `\n${bodyEnd}\n\n${notes}\n\n${bodyStart}\n`,
          ),
        },
        expected: failure("Release note body markers are out of order"),
      },
    ];
    return assertExactJsonModel(
      cases.map(({ expected }) => expected),
      async () => {
        const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-comment`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cases.map(({ input }) => input)),
        });
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
  [],
  120_000,
);
