import { expect } from "vitest";

import { compatScenario } from "../../support/scenario";

function entry(title: string, prNumber: number | null = null, breaking = false) {
  return {
    title,
    changesetDescription: breaking ? "Migrate `token` when required" : null,
    prNumber,
    packageNames: ["better-auth"],
    changeType: breaking ? "breaking" : "fix",
  };
}

function copy(title: string, migration: string | null = null) {
  return { title, migration };
}

function review(approved: boolean, feedback: string | null = null) {
  return { approved, feedback };
}

compatScenario(
  "release rewrite reviews and repairs copy before publishing ordered rewrites and fallbacks",
  async (ctx) => {
    const context = {
      alpha: entry("Alpha raw", 12),
      beta: entry("Beta raw", 13, true),
      gamma: entry("Gamma raw"),
      delta: entry("Delta raw", 14),
      epsilon: entry("Epsilon raw", 15, true),
    };
    const replies = [
      {
        rewrites: {
          alpha: copy(" Alpha copy "),
          beta: copy("Bad\ncopy", "Move `token`"),
          gamma: copy("Gamma first"),
          delta: copy("Delta rejected"),
          epsilon: copy("Epsilon first", "Move `token`"),
        },
      },
      {
        reviews: {
          alpha: review(true),
          beta: review(true),
          gamma: review(false, " Describe the user effect. "),
          delta: review(false),
          epsilon: review(false, " Clarify migration. "),
        },
      },
      {
        rewrites: {
          beta: copy("Beta repaired", "Move `token`"),
          gamma: copy(" Gamma repaired "),
          epsilon: copy("Epsilon repaired"),
        },
      },
      {
        reviews: {
          beta: review(false, "Unclear migration."),
          gamma: review(true),
          epsilon: review(true),
        },
      },
    ];
    const fallback = [
      { title: "Beta raw", prNumber: 13, reason: "Unclear migration." },
      { title: "Delta raw", prNumber: 14, reason: "The rewrite was not approved by review." },
      {
        title: "Epsilon raw",
        prNumber: 15,
        reason: "The rewrite did not pass deterministic copy validation.",
      },
    ];
    const ids = Array.from({ length: 17 }, (_, i) => `entry-${i}`);
    const groups = [ids.slice(0, 16), ids.slice(16)];
    const batched = Object.fromEntries(ids.map((id) => [id, entry(`Raw ${id}`)]));
    const batchedReplies = groups.flatMap((group) => [
      { rewrites: Object.fromEntries(group.map((id) => [id, copy(`Rewrite ${id}`)])) },
      { reviews: Object.fromEntries(group.map((id) => [id, review(true)])) },
    ]);
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-rewrite`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([
        { context, replies },
        { context: batched, replies: batchedReplies },
        { context: JSON.parse('{"__proto__":{}}'), replies: [] },
      ]),
    });
    expect(response.status).toBe(200);
    const receipts = await response.json();
    expect(receipts).toHaveLength(3);
    const [main, split, invalid] = receipts;
    const phases = main.requests.map(
      (request: { body: { responseFormat: { name: string } } }) => request.body.responseFormat.name,
    );
    expect(phases).toEqual([
      "release_note_rewrites",
      "release_note_reviews",
      "release_note_repairs",
      "release_note_repair_reviews",
    ]);
    expect(main.code).toBe(0);
    expect(main.body).toBe(
      JSON.stringify(
        {
          rewrites: [
            { id: "alpha", ...copy("Alpha copy") },
            { id: "gamma", ...copy("Gamma repaired") },
          ],
        },
        null,
        2,
      ),
    );
    expect(main.actions).toBe(`fallbacks<<<delimiter>\n${JSON.stringify(fallback)}\n<delimiter>\n`);
    expect(main.stdout).toBe(
      [
        "AI generation: anthropic/claude-sonnet-5.5 (8 tokens)",
        "AI generation: openai/gpt-6.1-sol (8 tokens)",
        "AI generation: anthropic/claude-sonnet-5.5 (8 tokens)",
        "AI generation: openai/gpt-6.1-sol (8 tokens)",
        "Wrote AI release-note rewrites to <output>",
        `Set output fallbacks (${JSON.stringify(fallback).length} characters)`,
        "",
      ].join("\n"),
    );
    expect(main.diagnostic).toBe(
      [
        "AI rewrite beta must have a single-line title",
        "Breaking AI rewrite epsilon must have a single-line migration",
        "Using deterministic copy for 3 release-note entries",
      ].join("\n"),
    );
    const repairPrompt = JSON.parse(main.requests[2].body.prompt[1].content[0].text);
    expect(Object.keys(repairPrompt.context)).toEqual(["beta", "gamma", "epsilon"]);
    expect(repairPrompt.feedback).toEqual({
      beta: "AI rewrite beta must have a single-line title",
      gamma: "Describe the user effect.",
      epsilon: "Clarify migration.",
    });
    expect(split.code).toBe(0);
    expect(split.diagnostic).toBe("");
    expect(split.actions).toBe("fallbacks<<<delimiter>\n[]\n<delimiter>\n");
    expect(split.body).toBe(
      JSON.stringify({ rewrites: ids.map((id) => ({ id, ...copy(`Rewrite ${id}`) })) }, null, 2),
    );
    expect(split.requests).toHaveLength(4);
    expect(split.requests[0].body.responseFormat.schema.properties.rewrites.required).toEqual(
      groups[0],
    );
    expect(split.requests[2].body.responseFormat.schema.properties.rewrites.required).toEqual(
      groups[1],
    );
    expect(invalid).toEqual({
      code: 1,
      body: null,
      stdout: "",
      actions: "",
      requests: [],
      diagnostic: "Invalid release rewrite key __proto__\n✖ must not be a prototype property",
    });
    return receipts;
  },
  [],
  120_000,
);
