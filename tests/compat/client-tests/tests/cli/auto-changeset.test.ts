import { expect } from "vitest";

import { compatScenario } from "../../support/scenario";

const mainFile = "packages/better-auth/src/index.ts";
const manualFile = ".changeset/manual.md";
const generatedFile = ".changeset/pr-42.md";
const defaultTitle = "fix(auth): Repair sign-in";

function file(filename: string, patch?: string) {
  return { filename, status: "modified", additions: 2, deletions: 1, patch };
}

function pull(options: { title?: string; body?: string; head?: string; base?: string } = {}) {
  return {
    title: options.title ?? defaultTitle,
    body: options.body ?? null,
    user: { login: "example" },
    labels: [],
    head: { ref: options.head ?? "fix/test", repo: { full_name: "owner/project" } },
    base: { ref: options.base ?? "next" },
  };
}

function actions(fields: readonly [name: string, value: string][]) {
  return fields.map(([name, value]) => `${name}<<<delimiter>\n${value}\n<delimiter>\n`).join("");
}

interface CaseReceipt {
  code: number;
  diagnostic: string;
  stdout: string;
  actions: string;
  requests: {
    path: string;
    authenticated: boolean;
    request?: {
      maxOutputTokens: number;
      responseFormat: { name: string };
      prompt: [{ content: string }, { content: { text: string }[] }];
    };
  }[];
}

compatScenario(
  "automatic changesets apply branch policy and report generated and fallback descriptions",
  async (ctx) => {
    const title = "feat!: Improve sign-in errors";
    const summary = "Explain invalid sign-in credentials.";
    const cubic = `Ordinary PR text\n<!-- This is an auto-generated description by cubic. -->\n---\n\n## Summary by cubic\n\n${summary}\n- **Details**\n<!-- End of auto-generated description by cubic. -->`;
    const firstPage = [file(mainFile, "+new\n-old"), file(manualFile), file(generatedFile)];
    const secondPage = Array.from({ length: 52 }, (_, index) =>
      file(`packages/core/src/${index}.ts`),
    );
    const expectedFiles = [...firstPage, ...secondPage]
      .slice(0, 50)
      .map(({ filename }) => filename);
    const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/auto-changeset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([
        { pull: pull({ head: "next", base: "main" }), files: [file(mainFile)] },
        { pull: pull(), files: [file("packages/release-tooling/src/index.ts")], force: true },
        { pull: pull(), files: [file(mainFile), file(manualFile)] },
        { pull: pull({ title, base: "v1.7.x" }), files: [file(mainFile)] },
        {
          pull: pull({ title, body: cubic, base: "main" }),
          files: firstPage,
          secondPage,
          force: true,
          gatewayDescription: "  Give clearer sign-in errors.  ",
        },
        {
          pull: pull({ title: "fix: ## Unsupported heading" }),
          files: [file(mainFile)],
          gatewayDescription: "# Forbidden heading",
        },
        { pull: pull(), files: [file(mainFile)], withoutGateway: true, number: "0x2a" },
        { pull: null, files: [] },
        { pull: pull(), files: [], number: "0" },
      ]),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const receipts = (await response.json()) as CaseReceipt[];
    expect(receipts.map(({ code }) => code)).toEqual([0, 0, 0, 0, 0, 0, 0, 1, 1]);
    expect(
      receipts.every(({ requests }) => requests.every(({ authenticated }) => authenticated)),
    ).toBe(true);
    const skipReasons = [
      "promote PR (next → main) already contains versioned changesets",
      "no publishable package files changed",
      "manual changeset already exists",
      "minor bump on v1.7.x (patch only). Retarget this PR to next.",
    ];
    expect(receipts.slice(0, 4).map(({ actions }) => actions)).toEqual(
      skipReasons.map((reason) =>
        actions([
          ["skip", "true"],
          ["skip_reason", reason],
        ]),
      ),
    );
    const [generated, fallback, missingCredentials, missingPull, invalidNumber] = receipts.slice(4);
    expect(generated?.diagnostic).toBe("");
    expect(generated?.actions).toBe(
      actions([
        ["has_existing", "true"],
        ["has_existing", "true"],
        ["skip", "false"],
        ["bump", "patch"],
        ["frontmatter", '"better-auth": patch'],
        ["pr_title", title],
        ["cubic_summary", summary],
        ["fallback_description", summary],
        ["description", "Give clearer sign-in errors."],
        ["changed_files", expectedFiles.join("\n")],
      ]),
    );
    expect(generated?.stdout).toContain("Capping minor to patch on main (patch-only branch)\n");
    expect(generated?.stdout).toContain("AI generation: anthropic/claude-haiku-5.5 (8 tokens)\n");
    expect(generated?.requests.map(({ path }) => path)).toEqual([
      "/repos/owner/project/pulls/42",
      "/repos/owner/project/pulls/42/files?page=2&per_page=100",
      "/repos/owner/project/pulls/42/files?per_page=100",
      "/v4/ai/language-model",
    ]);
    const request = generated?.requests.at(-1)?.request;
    expect(request?.maxOutputTokens).toBe(1_200);
    expect(request?.responseFormat.name).toBe("changeset_description");
    const prompt = {
      title,
      bump: "patch",
      changedFiles: expectedFiles,
      cubicSummary: summary,
      diff: [...firstPage, ...secondPage]
        .map(
          ({ filename, status, additions, deletions, patch }) =>
            `${filename} (${status}, +${additions}/-${deletions})${patch ? `\n${patch}` : ""}`,
        )
        .join("\n\n"),
    };
    expect(request?.prompt[1].content[0]?.text).toBe(JSON.stringify(prompt, null, 2));
    expect(fallback?.diagnostic).toBe(
      "AI changeset rewrite failed; using deterministic fallback: AI generation changeset_description did not match its schema (anthropic/claude-haiku-5.5, 8 tokens, finish reason: stop): description: custom",
    );
    expect(fallback?.actions).toContain(
      "description<<<delimiter>\nUpdate user-facing package behavior.\n<delimiter>\n",
    );
    expect(missingCredentials?.actions).toContain(
      "description<<<delimiter>\nRepair sign-in\n<delimiter>\n",
    );
    expect(missingCredentials?.diagnostic).toContain(
      "Unauthenticated. Configure AI_GATEWAY_API_KEY",
    );
    expect(missingPull?.diagnostic).toBe(
      "GET /repos/owner/project/pulls/42 - 404 with id UNKNOWN in <time>\nPull request #42 was not found",
    );
    expect(missingPull?.actions).toBe("");
    expect(invalidNumber).toEqual({
      code: 1,
      diagnostic: "PR_NUMBER must be a positive integer",
      stdout: "",
      actions: "",
      requests: [],
    });
    return receipts;
  },
  [],
  120_000,
);
