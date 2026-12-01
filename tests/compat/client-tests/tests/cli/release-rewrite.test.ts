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

compatScenario(
  "release rewrite matches Gateway authentication, structured errors, retries and repair failure",
  async (ctx) => {
    const context = { alpha: entry("Alpha raw", 12) };
    const valid = { rewrites: { alpha: copy("Alpha copy") } };
    const approved = { reviews: { alpha: review(true) } };
    const rejected = { reviews: { alpha: review(false, "Describe the effect") } };
    const http = (status: number, type: string, message: string, generationId?: string) => ({
      http: {
        status,
        headers: { "retry-after-ms": "0", "retry-after": "15" },
        body: { error: { type, message }, generationId },
      },
    });
    const disposable = http(500, "internal_server_error", "Try again");
    const permanent = http(400, "invalid_request_error", "Rejected");
    const missing = http(404, "model_not_found", "Model unavailable", "fixture-generation");
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-rewrite`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([
        { context, credentials: "none", replies: [] },
        { context, credentials: "oidc", replies: [valid, approved] },
        {
          context,
          credentials: "both",
          replies: [http(401, "authentication_error", "Private provider detail")],
        },
        { context, replies: [http(409, "invalid_request_error", "Try again"), valid, approved] },
        { context, replies: [disposable, disposable, disposable] },
        { context, replies: [disposable, missing] },
        { context, replies: [{ text: "{broken" }] },
        {
          context,
          replies: [
            {
              rewrites: { alpha: { title: 23, migration: [], privateKey: 42 }, unpredictable: {} },
              invalid: true,
            },
          ],
        },
        { context, replies: [valid, { reviews: { alpha: review(false, " ") } }] },
        { context, replies: [valid, rejected, permanent] },
      ]),
    });
    expect(response.status).toBe(200);
    const receipts = await response.json();
    expect(receipts.map((receipt: { code: number }) => receipt.code)).toEqual([
      1, 0, 1, 0, 1, 1, 1, 1, 1, 0,
    ]);
    const methods = (index: number) =>
      receipts[index].requests.map((request: { authMethod: string }) => request.authMethod);
    expect(methods(0)).toEqual([]);
    expect(methods(1)).toEqual(["oidc", "oidc"]);
    expect(methods(2)).toEqual(["api-key"]);
    expect(methods(3)).toEqual(["api-key", "api-key", "api-key"]);
    expect(methods(4)).toHaveLength(3);
    expect(methods(5)).toHaveLength(2);
    expect(
      receipts.every((receipt: { requests: { authenticated: boolean }[] }) =>
        receipt.requests.every(({ authenticated }) => authenticated),
      ),
    ).toBe(true);
    const authenticationError =
      "GatewayError: Unauthenticated. Configure AI_GATEWAY_API_KEY or use a provider module. Learn more: https://ai-sdk.dev/unauthenticated-ai-gateway";
    expect(receipts.map((receipt: { diagnostic: string }) => receipt.diagnostic)).toEqual([
      authenticationError,
      "",
      authenticationError,
      "",
      "AI_RetryError: Failed after 3 attempts. Last error: GatewayInternalServerError: Try again",
      "AI_RetryError: Failed after 2 attempts with non-retryable error: 'GatewayModelNotFoundError: Model unavailable [fixture-generation]'",
      "AI generation release_note_rewrites did not match its schema (anthropic/claude-sonnet-5.5, 8 tokens, finish reason: stop): output was not valid JSON",
      "AI generation release_note_rewrites did not match its schema (anthropic/claude-sonnet-5.5, 8 tokens, finish reason: stop): rewrites.alpha.title: invalid_type; rewrites.alpha.migration: invalid_type; rewrites.alpha: unrecognized_keys; rewrites: unrecognized_keys; (root): unrecognized_keys",
      "AI generation release_note_reviews did not match its schema (openai/gpt-6.1-sol, 8 tokens, finish reason: stop): reviews.alpha.feedback: too_small",
      "AI release-note repair failed; using deterministic copy for alpha: Rejected\nUsing deterministic copy for 1 release-note entry",
    ]);
    expect(receipts[9].actions).toBe(
      'fallbacks<<<delimiter>\n[{"title":"Alpha raw","prNumber":12,"reason":"Describe the effect"}]\n<delimiter>\n',
    );
    expect(receipts[9].body).toBe(JSON.stringify({ rewrites: [] }, null, 2));
    return receipts;
  },
  [],
  120_000,
);

compatScenario(
  "release rewrite resolves Actions files from the process directory and preserves artifacts on missing output",
  async (ctx) => {
    const context = { alpha: entry("Alpha raw", 12) };
    const replies = [
      { rewrites: { alpha: copy("Alpha copy") } },
      { reviews: { alpha: review(true) } },
    ];
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-rewrite`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([
        { context, replies, actionsFile: "relative" },
        { context, replies, actionsFile: "missing" },
      ]),
    });
    expect(response.status).toBe(200);
    const receipts = await response.json();
    expect(receipts).toHaveLength(2);
    const [relative, missing] = receipts;
    const body = JSON.stringify({ rewrites: [{ id: "alpha", ...copy("Alpha copy") }] }, null, 2);
    expect(relative.code).toBe(0);
    expect(relative.body).toBe(body);
    expect(relative.diagnostic).toBe("");
    expect(relative.actions).toBe("fallbacks<<<delimiter>\n[]\n<delimiter>\n");
    expect(missing.code).toBe(1);
    expect(missing.body).toBe(body);
    expect(missing.actions).toBeNull();
    expect(missing.diagnostic).toBe("Missing file at path: actions-1.txt");
    expect(missing.stdout).toMatch(/Wrote AI release-note rewrites to <output>\n$/);
    return receipts;
  },
  [],
  120_000,
);

compatScenario(
  "release rewrite uses a linked project's valid cached OIDC credential",
  async (ctx) => {
    const context = { alpha: entry("Alpha raw", 12) };
    const replies = [
      { rewrites: { alpha: copy("Alpha copy") } },
      { reviews: { alpha: review(true) } },
    ];
    const credentials = [
      { credentials: "none", oidcCache: "valid" },
      { credentials: "expired-oidc", oidcCache: "valid" },
      { credentials: "oidc", oidcCache: "expired" },
      { credentials: "none", oidcCache: "expired" },
      { credentials: "none", oidcCache: "invalid" },
      { credentials: "malformed-oidc", oidcCache: "valid" },
    ];
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-rewrite`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(credentials.map((config) => ({ context, replies, ...config }))),
    });
    expect(response.status).toBe(200);
    const receipts = await response.json();
    expect(receipts).toHaveLength(6);
    const body = JSON.stringify({ rewrites: [{ id: "alpha", ...copy("Alpha copy") }] }, null, 2);
    const authenticationError =
      "GatewayError: Unauthenticated. Configure AI_GATEWAY_API_KEY or use a provider module. Learn more: https://ai-sdk.dev/unauthenticated-ai-gateway";
    for (const receipt of receipts.slice(0, 3)) {
      expect(receipt.code).toBe(0);
      expect(receipt.body).toBe(body);
      expect(receipt.requests).toHaveLength(2);
      for (const request of receipt.requests) {
        expect(request).toMatchObject({ authMethod: "oidc", authenticated: true });
      }
    }
    for (const receipt of receipts.slice(3)) {
      expect(receipt.code).toBe(1);
      expect(receipt.body).toBeNull();
      expect(receipt.diagnostic).toBe(authenticationError);
      expect(receipt.requests).toEqual([]);
    }
    return receipts;
  },
  [],
  120_000,
);
