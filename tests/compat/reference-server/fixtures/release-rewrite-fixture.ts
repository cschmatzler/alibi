import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";
import { withReleaseSource } from "./release-render-fixture";

const execute = promisify(execFile);

const program = `
import { readFileSync, writeFileSync } from "node:fs";
import { runReleaseNotes } from "./packages/release-tooling/src/release-notes/pipeline.ts";
import { runCommand } from "./packages/release-tooling/src/command.ts";
const [contextPath, outputPath, replyPath, receiptPath] = process.argv.slice(2);
const replies = JSON.parse(readFileSync(replyPath, "utf8"));
const requests = [];
globalThis.fetch = async (target, options) => {
  const url = new URL(target);
  if (url.hostname !== "ai-gateway.vercel.sh" || url.pathname !== "/v4/ai/language-model") {
    throw new Error("Unexpected Gateway address");
  }
  const headers = new Headers(options.headers);
  const body = JSON.parse(options.body);
  delete body.headers["user-agent"];
  requests.push({
    body, model: headers.get("ai-language-model-id"),
    specification: headers.get("ai-language-model-specification-version"),
    protocol: headers.get("ai-gateway-protocol-version"),
    streaming: headers.get("ai-language-model-streaming"),
    authMethod: headers.get("ai-gateway-auth-method"),
    authenticated: headers.get("authorization") === "Bearer fixture-token",
  });
  const reply = replies.shift();
  if (reply === undefined) throw new Error("Unexpected Gateway call");
  if (reply.error) return Response.json({ error: reply.error }, { status: 400 });
  return Response.json({
    content: [{ type: "text", text: JSON.stringify(reply) }],
    finishReason: { unified: "stop", raw: "stop" },
    usage: { inputTokens: { total: 3 }, outputTokens: { total: 5 } },
    warnings: [],
  });
};
await runCommand(() => runReleaseNotes({ type: "rewrite", contextPath, outputPath }));
writeFileSync(receiptPath, JSON.stringify(requests));
`;

export async function releaseRewriteFixture(request: Request) {
  const cases = (await request.json()) as { context: unknown; replies: unknown[] }[];
  return withReleaseSource(async (checkout) => {
    const script = join(checkout, "compat-release-rewrite.mjs");
    await writeFile(script, program);
    const observations = [];
    for (const [index, input] of cases.entries()) {
      const context = join(checkout, `context-${index}.json`);
      const output = join(checkout, `rewrites-${index}.json`);
      const replies = join(checkout, `replies-${index}.json`);
      const requests = join(checkout, `requests-${index}.json`);
      const actions = join(checkout, `actions-${index}.txt`);
      await Promise.all([
        writeFile(context, JSON.stringify(input.context)),
        writeFile(replies, JSON.stringify(input.replies)),
        writeFile(actions, ""),
      ]);
      const result = await collectCliExit(
        execute(process.execPath, [script, context, output, replies, requests], {
          cwd: checkout,
          timeout: 20_000,
          env: {
            PATH: process.env.PATH,
            NO_COLOR: "1",
            GITHUB_OUTPUT: actions,
            AI_GATEWAY_API_KEY: "fixture-token",
          },
        }),
      );
      const body = await readFile(output, "utf8").catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
        return null;
      });
      observations.push({
        code: result.code,
        body,
        stdout: result.stdout.replace(output, "<output>"),
        diagnostic: result.stderr
          .split(/\n {4}at /)[0]
          ?.replace(/^Error: /, "")
          .replace(context, "<context>")
          .trimEnd(),
        requests: JSON.parse(await readFile(requests, "utf8")),
        actions: (await readFile(actions, "utf8")).replace(
          /ghadelimiter_[\da-f-]+/g,
          "<delimiter>",
        ),
      });
    }
    return Response.json(observations);
  });
}
